//! Building one record's instruction stream, the way a frontend builds one.
//!
//! A body is emitted forward, with a branch naming a label and leaving the
//! byte for later, and the labels are bound once at the end. It knows zero
//! source languages: it is the encoding half, and it is one of the two places
//! in this crate that writes an operand byte.
//!
//! # Why there are two encoders here
//!
//! They are driven from opposite directions and each shape serves its own
//! driver. [`crate::emit`] is driven by a backend through
//! [`::polytime_core::machine::Machine`]: one directive at a time, targets
//! named as step ordinals the backend already counted, into a const-generic
//! arena, allocating nothing, because a machine is hardware as often as
//! software. This one is driven by a frontend that is still lowering: it
//! hands out labels before it knows where they land, names a relocation
//! against a *symbol* it has yet to place, reorders nothing, and allocates,
//! because a frontend reading a source file already has a heap.
//!
//! What they share is where they end: both answer something
//! [`crate::image`] turns into a `.poly`, and [`InstructionStream::new`]
//! checks both before a byte of container is written.
//!
//! # Why the check stands at the push as well as at the encoder
//!
//! [`Body::push`] stops at an operand shape the ISA has no room for at the
//! point the instruction is selected, naming the opcode. That is what makes
//! a wrong operand layout findable: the encoder stops the same body later,
//! and by then the selection that chose it is gone. It has caught two
//! encoding bugs that reading missed.
//!
//! This is where the design puts it. A frontend stops at PolyASM operations
//! and registers; encoding, instruction checks, register mapping, frame
//! layout and byte output are the machine's. So every frontend emits through
//! this, and [`PacketRow`] and [`RegisterRow`] are the one spelling of a
//! packet site and of a register-instruction call they all share.

use ::alloc::{string::String, vec::Vec};
use ::core::num::NonZeroU32;

use ::polyasm_format::{
    access::GuardedRegisters,
    executable::{
        InstructionRecord, InstructionStream, Opcode, OperandLayout,
        OperandSite, PACKED_REGISTER_BITS, PACKED_SHIFT_AMOUNT_MASK,
        Relocation, RelocationKind, RelocationTarget,
    },
    ir::Request,
    register::Register,
    saved::{FrameSave, carried},
    written::{Written, written},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::{Calling, Environment},
    machine::{Called, Emitter, Finishing, Labeled, Selecting, Trapped},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::Primitive,
};

use crate::{
    consts::{
        DISPLACEMENT_BYTES, PACKET_ROW_BYTES, RECORD_NAME_BYTES,
        REGISTER_LIMIT, SCRATCH,
    },
    emit::PolyasmMachine,
    select::{Selected, operand_bytes},
};

/// One emitted instruction whose branch target is still a label.
struct Pending {
    /// The named instruction this frame carries.
    opcode: Opcode,
    /// The operand bytes it is selected with, target bytes still zero.
    operands: Vec<u8>,
    /// Where its transfers' distances are to be written.
    patches: Vec<Patch>,
    /// Whether the body took this row back before it closed.
    ///
    /// A retracted row is still in this list because everything that names a
    /// row names it by the position it was pushed at — a bound label, a
    /// relocation's instruction — and removing an element would move every
    /// one of those. It contributes no bytes and becomes no record, so a
    /// label bound to it lands on the next row that does.
    retracted: bool,
}

/// Where a label's resolved displacement is written.
struct Patch {
    /// The operand byte the four-byte distance begins at.
    at: usize,
    /// How far from the instruction start the distance is measured.
    origin: usize,
    /// The label whose landing the distance is measured to.
    label: usize,
}

/// One relocation named against an operand this body has yet to place.
struct Site {
    /// Which emitted instruction carries the operand.
    instruction: usize,
    /// How the linker is to write the resolved value.
    kind: RelocationKind,
    /// The symbol the relocation names, kept for the emitted image.
    name: String,
    /// The operand byte within that instruction the value is written at.
    operand: usize,
    /// Which namespace the target lives in.
    target: RelocationTarget,
    /// The index within that namespace.
    target_index: u32,
    /// How far into the target the value points.
    target_offset: u32,
}

/// What one finished body answers with.
pub struct Emitted {
    /// The framed instruction stream, ready to become a record's code.
    pub stream: InstructionStream,
    /// Relocations resolved against the finished stream, offset-ascending.
    pub relocations: Vec<Relocation>,
    /// Source call requests paired with their final record-local PCs.
    pub call_requests: Vec<(u32, Request)>,
}

/// One already-pushed row's four-byte word, written again.
///
/// # Why a body writes a word twice
///
/// A prologue states what the body promises its caller, and a body promises
/// exactly the callee-saved registers it destroys. Which those are stays
/// unknown while the prologue is being written — the first row of the body
/// is emitted before the register that decides the promise has been handed
/// to anything — so the frontend writes what it knows and comes back.
///
/// The alternative is to select the body twice and tell the second selection
/// what the first destroyed, and that answers a promise about another body:
/// two selections of one function are two functions. This is one selection,
/// read after it finished.
///
/// The word is four bytes and stays four bytes, so every other row keeps
/// where it lands.
pub struct FrameWord {
    /// Which pushed row is written again, as [`Body::position`] answered it.
    pub at: usize,
    /// The word that row is to carry instead of the one it was pushed with.
    pub carried: u32,
}

/// One already-pushed row the body takes back before it closes.
///
/// A prologue that promises nothing is a prologue with no row in it, and a
/// row carrying an empty promise is a different thing: it is a step a
/// machine performs, and a leaf body that saves nothing and allocates nothing
/// pays two of them, one at each end. So the row's absence answers the
/// emptiness.
///
/// The row keeps its position and contributes nothing. See [`Pending`] for
/// why it stays in the list.
pub struct Retracted {
    /// Which pushed row is taken back, as [`Body::position`] answered it.
    pub at: usize,
}

/// One packet row a frontend spells at an instruction site.
///
/// Every packet row reads one shape: the register it answers in, the packet
/// context (the window start for a range), the offset an indexed load reads
/// or the window end a range reads, and the constant an absolute load or a
/// range carries. Every frontend spells its packet sites through this one
/// row: [`Body::packet`] queues it in a body, and [`PacketRow::write`] writes
/// its operand bytes into a frame a frontend builds itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PacketRow {
    /// The register the row answers in.
    pub answer: Register,
    /// The bits of the displacement an absolute load carries, or the length
    /// a range tests.
    pub constant: Option<u32>,
    /// The packet context register, or the window start a range reads.
    pub context: Register,
    /// The packet instruction.
    pub opcode: Opcode,
    /// The offset an indexed load reads, or the window end a range reads.
    pub operand: Option<Register>,
}

impl PacketRow {
    /// Reads one selection as the packet row it names, and answers `None`
    /// for a selection of another instruction.
    ///
    /// # Errors
    ///
    /// Answers `Err` for a packet selection that leaves a register of its
    /// schema empty or carries a displacement past signed 32 bits.
    pub fn selected(selected: &Selected) -> Result<Option<Self>> {
        let opcode = selected.opcode();
        let layout = opcode.operand_layout();
        let register =
            |slot: usize| {
                selected.registers.get(slot).copied().flatten().ok_or_else(
                    || {
                        error!(
                            InvalidInput,
                            "{opcode:?} leaves register {slot} empty"
                        )
                    },
                )
            };
        let (operand, constant) = match layout {
            OperandLayout::PacketAbsolute => {
                let displacement =
                    i32::try_from(selected.immediate).map_err(|_| {
                        error!(
                            InvalidInput,
                            "{opcode:?} displacement exceeds signed 32 bits"
                        )
                    })?;
                (None, Some(displacement.cast_unsigned()))
            }
            OperandLayout::PacketBoundary => (None, None),
            OperandLayout::PacketIndirect => (Some(register(2)?), None),
            OperandLayout::PacketRange => {
                (Some(register(2)?), Some(selected.auxiliary))
            }
            _ => return Ok(None),
        };
        Ok(Some(Self {
            answer: register(0)?,
            constant,
            context: register(1)?,
            opcode,
            operand,
        }))
    }

    /// Writes the operand bytes this row's schema spells, and answers how
    /// many.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an opcode outside the packet rows, a row whose
    /// registers and constant depart from its opcode's schema, or a buffer
    /// shorter than the schema.
    pub fn write(&self, into: &mut [u8]) -> Result<usize> {
        let Self {
            answer,
            constant,
            context,
            opcode,
            operand,
        } = *self;
        let (answer, context) = (answer.number(), context.number());
        let (spelled, length): ([u8; PACKET_ROW_BYTES], usize) =
            match (opcode.operand_layout(), operand, constant) {
                (OperandLayout::PacketAbsolute, None, Some(constant)) => {
                    let [least, low, high, most] = constant.to_le_bytes();
                    ([answer, context, least, low, high, most, 0], 6)
                }
                (OperandLayout::PacketBoundary, None, None) => {
                    ([answer, context, 0, 0, 0, 0, 0], 2)
                }
                (OperandLayout::PacketIndirect, Some(offset), None) => {
                    ([answer, context, offset.number(), 0, 0, 0, 0], 3)
                }
                (OperandLayout::PacketRange, Some(end), Some(constant)) => {
                    let [least, low, high, most] = constant.to_le_bytes();
                    ([answer, context, end.number(), least, low, high, most], 7)
                }
                (layout, ..) => bail!(
                    InvalidInput,
                    "{opcode:?} spells a {layout:?} schema over other operands"
                ),
            };
        let (Some(slot), Some(source)) =
            (into.get_mut(..length), spelled.get(..length))
        else {
            bail!(OutOfMemory, "{opcode:?} spells {length} operand bytes")
        };
        slot.copy_from_slice(source);
        Ok(length)
    }
}

/// One register row a frontend spells at a call of its instruction.
///
/// An instruction a guest calls by its intrinsic reads and writes registers
/// alone when its schema names one register per slot, the answer first.
/// Every frontend spells such a call through this one row:
/// [`Body::register_row`] queues it in a body, and [`RegisterRow::write`]
/// writes its operand bytes into a frame a frontend builds itself.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegisterRow<'a> {
    /// The instruction.
    pub opcode: Opcode,
    /// The registers its schema names, in schema order, the answer first.
    pub registers: &'a [Register],
}

impl RegisterRow<'_> {
    /// Writes the operand bytes this row's schema spells, one per register,
    /// and answers how many.
    ///
    /// # Errors
    ///
    /// Answers `Err` for a schema that spells operands beside its registers,
    /// a register count apart from the schema's, or a buffer shorter than the
    /// schema.
    pub fn write(&self, into: &mut [u8]) -> Result<usize> {
        let Self { opcode, registers } = *self;
        let named = opcode
            .banks()
            .slots()
            .iter()
            .take_while(|bank| bank.is_some())
            .count();
        if operand_bytes(opcode) != Some(named) || registers.len() != named {
            bail!(
                InvalidInput,
                "{opcode:?} spells {named} registers alone, and the row names {}",
                registers.len()
            )
        }
        let Some(slots) = into.get_mut(..named) else {
            bail!(OutOfMemory, "{opcode:?} spells {named} operand bytes")
        };
        for (slot, register) in slots.iter_mut().zip(registers) {
            *slot = register.number();
        }
        Ok(named)
    }
}

/// One record's instructions, in emission order.
pub struct Body {
    labels: Vec<Option<usize>>,
    linear: [u8; 0],
    operand_offset: u16,
    pending: Vec<Pending>,
    call_requests: Vec<(usize, Request)>,
    registers: [u64; REGISTER_LIMIT],
    sites: Vec<Site>,
}

impl Body {
    /// Opens an empty body encoded at the given instruction pitch.
    #[inline]
    pub fn new(operand_offset: u16) -> Self {
        Self {
            labels: Vec::new(),
            linear: [],
            operand_offset,
            pending: Vec::new(),
            call_requests: Vec::new(),
            registers: [0; REGISTER_LIMIT],
            sites: Vec::new(),
        }
    }

    /// Reserves a label a branch names before its target is emitted.
    #[inline]
    pub fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    /// Binds a label to the next instruction emitted.
    #[inline]
    pub fn bind(&mut self, label: usize) -> Result<()> {
        match self.labels.get_mut(label) {
            None => bail!(InvalidInput, "no such label"),
            Some(slot) => {
                *slot = Some(self.pending.len());
                Ok(())
            }
        }
    }

    /// Queues one row whose operand bytes are `runs` laid end to end, and
    /// whose transfers are `patches`.
    #[inline]
    fn queue(&mut self, opcode: Opcode, runs: &[&[u8]], patches: Vec<Patch>) {
        self.pending.push(Pending {
            opcode,
            operands: runs.concat(),
            patches,
            retracted: false,
        });
    }

    /// Answers the label a transfer to directed step `target` names.
    #[inline]
    fn target_label(&mut self, target: u32) -> Result<usize> {
        let label = usize::try_from(target).map_err(|_| {
            error!(
                InvalidInput,
                "a target does not fit this body's label table"
            )
        })?;
        let length = label.checked_add(1).ok_or_else(|| {
            error!(
                InvalidInput,
                "a target does not fit this body's label table"
            )
        })?;
        if self.labels.len() < length {
            self.labels.resize(length, None);
        }
        Ok(label)
    }

    /// Queues one packet row, spelled through [`PacketRow::write`].
    ///
    /// # Errors
    ///
    /// Answers `Err` where the row departs from its opcode's schema.
    pub fn packet(&mut self, row: PacketRow) -> Result<()> {
        let mut bytes = [0_u8; SCRATCH];
        let length = row.write(&mut bytes)?;
        let Some(spelled) = bytes.get(..length) else {
            bail!(OutOfMemory, "{:?} spells {length} bytes", row.opcode)
        };
        self.queue(row.opcode, &[spelled], Vec::new());
        Ok(())
    }

    /// Queues one register row, spelled through [`RegisterRow::write`].
    ///
    /// # Errors
    ///
    /// Answers `Err` where the row departs from its opcode's schema.
    pub fn register_row(&mut self, row: RegisterRow<'_>) -> Result<()> {
        let mut bytes = [0_u8; SCRATCH];
        let length = row.write(&mut bytes)?;
        let Some(spelled) = bytes.get(..length) else {
            bail!(OutOfMemory, "{:?} spells {length} bytes", row.opcode)
        };
        self.queue(row.opcode, &[spelled], Vec::new());
        Ok(())
    }

    /// Answers the position the next row pushed will take.
    ///
    /// What [`FrameWord`] and [`Retracted`] name a row by. It is asked before
    /// the row is pushed rather than answered by the push, so that every
    /// emitter here keeps the one return type it has and a caller that wants
    /// no position pays nothing for one.
    #[inline]
    #[must_use]
    pub fn position(&self) -> usize {
        self.pending.len()
    }

    /// Carries a source request with a call's emitted row position.
    #[inline]
    pub fn request_call_site(&mut self, at: usize, requested: Request) {
        self.call_requests.push((at, requested));
    }

    /// Whether any row pushed since one position writes a register that no
    /// operand of it names.
    ///
    /// # What a frontend asks this for
    ///
    /// A lowering that holds a value in a register and wants to read it back
    /// there rather than out of the frame owes one guarantee: that nothing
    /// between the writing and the reading wrote that register. Every
    /// destination this body is handed comes out of the frontend's own
    /// register file, so the file answers for all of them — except the rows
    /// that write registers they leave unnamed, which the file stays blind
    /// to.
    ///
    /// [`::polyasm_format::written::Written`] names exactly those two:
    /// `Unnamed` is the six frame directives, whose bank a restore writes
    /// whole, and `Called` is the seven rows that enter another body, where
    /// what is destroyed belongs to the convention. The registry answers both
    /// off the row's own schema, so a row added under either schema is
    /// answered by carrying it and a reader here goes short of nothing.
    ///
    /// A retracted row is counted with the rest. It contributes no byte and
    /// therefore writes nothing, so passing over it would answer `false`
    /// where this answers `true` — the safe direction is the one that keeps
    /// the reading, and a retraction that happened after a reader asked
    /// leaves the answer standing.
    #[inline]
    #[must_use]
    pub fn writes_unnamed_registers(&self, since: usize) -> bool {
        self.pending.iter().skip(since).any(|pending| {
            matches!(
                written(pending.opcode),
                Written::Unnamed | Written::Called
            )
        })
    }

    /// Writes one already-pushed row's four-byte word again.
    ///
    /// Stops with an error at a position no row stands at, and stops at a row
    /// whose operands are other than one four-byte word: a rewrite that
    /// changed an operand length would move every row after it, and every
    /// distance already measured against them.
    pub fn rewrite_frame_word(&mut self, row: FrameWord) -> Result<()> {
        let FrameWord { at, carried } = row;
        let Some(pending) = self.pending.get_mut(at) else {
            bail!(InvalidInput, "no row stands at {at}");
        };
        let written = carried.to_le_bytes();
        if pending.operands.len() != written.len() {
            bail!(
                InvalidInput,
                "the row at {at} carries {} operand bytes and not one word",
                pending.operands.len()
            );
        }
        pending.operands.copy_from_slice(&written);
        Ok(())
    }

    /// Takes one already-pushed row back.
    ///
    /// Stops with an error at a position no row stands at. A row already taken
    /// back is taken back again without complaint, because the question the
    /// caller asked is whether the row is gone and it is.
    pub fn retract(&mut self, row: Retracted) -> Result<()> {
        let Retracted { at } = row;
        let Some(pending) = self.pending.get_mut(at) else {
            bail!(InvalidInput, "no row stands at {at}");
        };
        if !pending.patches.is_empty() {
            bail!(InvalidInput, "the row at {at} carries a transfer");
        }
        pending.retracted = true;
        Ok(())
    }

    /// Closes the body, binding every label and placing every relocation.
    ///
    /// A relocation is placed against the instruction it belongs to rather
    /// than against the byte its operand occupies, because that is what a
    /// pc-relative displacement is resolved against: the decoder adds what
    /// the linker wrote to the instruction's own program counter, so naming
    /// the operand instead would land every call short by the opcode width.
    pub fn finish(mut self) -> Result<Emitted> {
        let mut starts = Vec::with_capacity(self.pending.len() + 1);
        let mut placed = Vec::with_capacity(self.pending.len());
        let mut pc = 0_u32;
        let mut written = 0;
        for pending in &self.pending {
            starts.push(pc);
            if pending.retracted {
                placed.push(None);
                continue;
            }
            placed.push(Some(written));
            written += 1;
            let advance = u32::from(self.operand_offset)
                + u32::from_usize_or_max(pending.operands.len());
            match pc.checked_add(advance) {
                None => bail!(InvalidInput, "record code size overflows"),
                Some(next) => pc = next,
            }
        }
        starts.push(pc);
        for (index, pending) in self.pending.iter_mut().enumerate() {
            for patch in &pending.patches {
                let (at, label) = (patch.at, patch.label);
                let Some(Some(bound)) = self.labels.get(label).copied() else {
                    bail!(InvalidInput, "branch names an unbound label");
                };
                let Some(target) = starts.get(bound).copied() else {
                    bail!(InvalidInput, "branch names a target past the body");
                };
                let Some(origin) =
                    starts.get(index).copied().and_then(|start| {
                        start.checked_add(u32::try_from(patch.origin).ok()?)
                    })
                else {
                    bail!(InvalidInput, "branch sits past the body it is in");
                };
                let Some(displacement) = i64::from(target)
                    .checked_sub(i64::from(origin))
                    .and_then(|delta| i32::try_from(delta).ok())
                else {
                    bail!(InvalidInput, "branch displacement does not fit");
                };
                let Some(slot) = at
                    .checked_add(DISPLACEMENT_BYTES)
                    .and_then(|end| pending.operands.get_mut(at..end))
                else {
                    bail!(InvalidInput, "branch has no displacement operand");
                };
                slot.copy_from_slice(&displacement.to_le_bytes());
            }
        }
        let mut records = Vec::with_capacity(self.pending.len());
        for pending in &self.pending {
            if pending.retracted {
                continue;
            }
            let operands = pending.operands.clone();
            let advance =
                self.operand_offset + u16::from_usize_or_max(operands.len());
            records.push(InstructionRecord {
                advance,
                opcode: pending.opcode,
                operand_offset: self.operand_offset,
                operands,
            });
        }
        let stream = match InstructionStream::try_encoded(&records) {
            Err(error) => bail!(InvalidData, "stream does not frame: {error}"),
            Ok(stream) => stream,
        };
        let mut relocations = Vec::with_capacity(self.sites.len());
        for site in &self.sites {
            let Some(Some(record)) = placed.get(site.instruction).copied()
            else {
                bail!(InvalidData, "relocation names a row the body took back");
            };
            let Some(offset) = stream.operand_wire_offset(OperandSite {
                instruction: record,
                operand: site.operand,
            }) else {
                bail!(InvalidData, "relocation names no emitted operand");
            };
            let Some(place) = starts.get(site.instruction).copied() else {
                bail!(InvalidData, "relocation names no emitted instruction");
            };
            relocations.push(Relocation {
                addend: 0,
                kind: site.kind,
                name: site.name.clone(),
                offset,
                place_offset: place,
                target: site.target,
                target_index: site.target_index,
                target_offset: site.target_offset,
            });
        }
        let call_requests = self
            .call_requests
            .into_iter()
            .filter_map(|(at, requested)| {
                placed[at].map(|_| (starts[at], requested))
            })
            .collect();
        Ok(Emitted {
            stream,
            relocations,
            call_requests,
        })
    }
}

impl Environment for Body {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            inline_copy_bytes: None,
            instructions: Capabilities::POLYASM64
                .instructions
                .union(Instructions::FOLD_IMMEDIATE),
            ..Capabilities::POLYASM64
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this body emits PolyASM bytecode and never steps it"
        )
    }

    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "this body emits PolyASM bytecode and serves no host call"
        )
    }
}

/// Writes one operator row the way `Call1` is written: the descriptor
/// register and the record, under the row's own tag, so the image this
/// machine writes keeps every operator row a machine downstream answers.
/// Expanded over `polyasm_format::operator_table`.
macro_rules! operator_rows {
    ($($method:ident => $row:ident;)+) => {
        $(
            #[inline]
            fn $method(
                &mut self,
                row: &::polyasm_format::operands::carried::$row<'_>,
            ) -> Result<()> {
                let instruction = self.pending.len();
                let mut operands = Vec::with_capacity(5);
                operands.push(row.argument0.register.number());
                operands.extend_from_slice(&0_i32.to_le_bytes());
                self.pending.push(Pending {
                    opcode: Opcode::$row,
                    operands,
                    patches: Vec::new(),
                    retracted: false,
                });
                let mut name = [0; RECORD_NAME_BYTES];
                let name = crate::image::record_name(row.record, &mut name)?;
                self.sites.push(Site {
                    instruction,
                    kind: RelocationKind::PcRelative32,
                    name: name.into(),
                    operand: 1,
                    target: RelocationTarget::Function,
                    target_index: row.record,
                    target_offset: 0,
                });
                Ok(())
            }

        )+
    };
}

impl Emitter for Body {
    type Emit = Selected;

    const REGISTERS: usize = REGISTER_LIMIT;

    ::polyasm_format::operator_table!(operator_rows);

    #[inline]
    fn emit_Nop(
        &mut self,
        row: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Nop { .. } = row;
        self.queue(Opcode::Nop, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        row: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ret { .. } = row;
        self.queue(Opcode::Ret, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        row: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(Opcode::Call, &[&0_i32.to_le_bytes()], Vec::new());
        let mut name = [0; RECORD_NAME_BYTES];
        let name = crate::image::record_name(row.record, &mut name)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 0,
            target: RelocationTarget::Function,
            target_index: row.record,
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        row: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::Call1,
            &[&[row.argument0.register.number()], &0_i32.to_le_bytes()],
            Vec::new(),
        );
        let mut name = [0; RECORD_NAME_BYTES];
        let name = crate::image::record_name(row.record, &mut name)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 1,
            target: RelocationTarget::Function,
            target_index: row.record,
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        row: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::Call2,
            &[
                &[
                    row.argument0.register.number(),
                    row.argument1.register.number(),
                ],
                &0_i32.to_le_bytes(),
            ],
            Vec::new(),
        );
        let mut name = [0; RECORD_NAME_BYTES];
        let name = crate::image::record_name(row.record, &mut name)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 2,
            target: RelocationTarget::Function,
            target_index: row.record,
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        row: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::Call3,
            &[
                &[
                    row.argument0.register.number(),
                    row.argument1.register.number(),
                    row.argument2.register.number(),
                ],
                &0_i32.to_le_bytes(),
            ],
            Vec::new(),
        );
        let mut name = [0; RECORD_NAME_BYTES];
        let name = crate::image::record_name(row.record, &mut name)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 3,
            target: RelocationTarget::Function,
            target_index: row.record,
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        row: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::Call4,
            &[
                &[
                    row.argument0.register.number(),
                    row.argument1.register.number(),
                    row.argument2.register.number(),
                    row.argument3.register.number(),
                ],
                &0_i32.to_le_bytes(),
            ],
            Vec::new(),
        );
        let mut name = [0; RECORD_NAME_BYTES];
        let name = crate::image::record_name(row.record, &mut name)?;
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::PcRelative32,
            name: name.into(),
            operand: 4,
            target: RelocationTarget::Function,
            target_index: row.record,
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        row: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::CallIndirect { .. } = row;
        self.queue(
            Opcode::CallIndirect,
            &[&[row.target.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        row: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::Jump,
            &[&0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 0,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIf,
            &[&[row.condition.register.number()], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 1,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfNot,
            &[&[row.condition.register.number()], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 1,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq32I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq32I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult32U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult32U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq32U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq32U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt32U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt32U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq32U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq32U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXeq64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXneq64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslt64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXslteq64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq64I8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq64I32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult64U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXult64U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq64U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXulteq64U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt64U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt64U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq64U8,
            &[&[row.lhs.register.number(), row.rhs], &0_i32.to_le_bytes()],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq64U32,
            &[
                &[row.lhs.register.number()],
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let count = u32::try_from(row.arms.len()).map_err(|_| {
            error!(InvalidInput, "a jump table carries too many arms")
        })?;
        row.arms.first().ok_or_else(|| {
            error!(InvalidInput, "a jump table carries no arm")
        })?;
        let header = 1_usize + size_of::<u32>();
        let mut operands =
            Vec::with_capacity(header.saturating_add(
                DISPLACEMENT_BYTES.saturating_mul(row.arms.len()),
            ));
        operands.push(row.index.register.number());
        operands.extend_from_slice(&count.to_le_bytes());
        operands.resize(operands.capacity(), 0);
        let patches = row
            .arms
            .iter()
            .enumerate()
            .map(|(index, target)| {
                let target = target.as_ref().ok_or_else(|| {
                    error!(InvalidInput, "a jump table carries an absent arm")
                })?;
                let at = header
                    .saturating_add(DISPLACEMENT_BYTES.saturating_mul(index));
                Ok(Patch {
                    at,
                    origin: usize::from(self.operand_offset).saturating_add(at),
                    label: self.target_label(*target)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.pending.push(Pending {
            opcode: Opcode::BrTable32,
            operands,
            patches,
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmov { .. } = row;
        self.queue(
            Opcode::Xmov,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        row: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xzero { .. } = row;
        self.queue(Opcode::Xzero, &[&[row.into.register.number()]], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        row: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xone { .. } = row;
        self.queue(Opcode::Xone, &[&[row.into.register.number()]], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst8 { .. } = row;
        self.queue(
            Opcode::Xconst8,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst16 { .. } = row;
        self.queue(
            Opcode::Xconst16,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst32 { .. } = row;
        self.queue(
            Opcode::Xconst32,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst64 { .. } = row;
        self.queue(
            Opcode::Xconst64,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xadd32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.landing)?;
        self.queue(
            Opcode::XaddBrIfXneq32I32,
            &[
                &[row.lhs.register.number()],
                &row.by.to_le_bytes(),
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 9,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.landing)?;
        self.queue(
            Opcode::XaddBrIfXneq64I32,
            &[
                &[row.lhs.register.number()],
                &row.by.to_le_bytes(),
                &row.rhs.to_le_bytes(),
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 9,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Xacc32U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Xacc64U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Xand32U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Xand64U32,
            &[&[row.lhs.register.number()], &row.rhs.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U8 { .. } = row;
        self.queue(
            Opcode::Xadd32U8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U32 { .. } = row;
        self.queue(
            Opcode::Xadd32U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xadd64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U8 { .. } = row;
        self.queue(
            Opcode::Xadd64U8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U32 { .. } = row;
        self.queue(
            Opcode::Xadd64U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd32 { .. } = row;
        self.queue(
            Opcode::Xmadd32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.addend.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd64 { .. } = row;
        self.queue(
            Opcode::Xmadd64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.addend.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsub32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U8 { .. } = row;
        self.queue(
            Opcode::Xsub32U8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U32 { .. } = row;
        self.queue(
            Opcode::Xsub32U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsub64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U8 { .. } = row;
        self.queue(
            Opcode::Xsub64U8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U32 { .. } = row;
        self.queue(
            Opcode::Xsub64U32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        row: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XMul32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S8 { .. } = row;
        self.queue(
            Opcode::Xmul32S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S32 { .. } = row;
        self.queue(
            Opcode::Xmul32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        row: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XMul64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S8 { .. } = row;
        self.queue(
            Opcode::Xmul64S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S32 { .. } = row;
        self.queue(
            Opcode::Xmul64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz32 { .. } = row;
        self.queue(
            Opcode::Xctz32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz64 { .. } = row;
        self.queue(
            Opcode::Xctz64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz32 { .. } = row;
        self.queue(
            Opcode::Xclz32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz64 { .. } = row;
        self.queue(
            Opcode::Xclz64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt32 { .. } = row;
        self.queue(
            Opcode::Xpopcnt32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt64 { .. } = row;
        self.queue(
            Opcode::Xpopcnt64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xrotl32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xrotl64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xrotr32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xrotr64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshl32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr32S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr32U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshl64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xlowbits32U6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xlowbits64U6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshl32U6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr32SU6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr32UU6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshl64U6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr64SU6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        row: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let from = u16::from(row.from.register.number());
        let by = u16::from(row.by) & PACKED_SHIFT_AMOUNT_MASK;
        let packed = into
            | (from << PACKED_REGISTER_BITS)
            | (by << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xshr64UU6, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg32 { .. } = row;
        self.queue(
            Opcode::Xneg32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg64 { .. } = row;
        self.queue(
            Opcode::Xneg64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xeq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xneq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xslt64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xslteq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xult64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xulteq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xeq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xneq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xslt32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xslteq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsgt32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsgteq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xugt32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xugteq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsgt64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xsgteq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xugt64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xugteq64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq32,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgt64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXsgteq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugt64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.queue(
            Opcode::BrIfXugteq64,
            &[
                &[row.lhs.register.number(), row.rhs.register.number()],
                &0_i32.to_le_bytes(),
            ],
            Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xult32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xulteq32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O32 { .. } = row;
        self.queue(
            Opcode::XLoad8U32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O32 { .. } = row;
        self.queue(
            Opcode::XLoad8S32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O32 { .. } = row;
        self.queue(
            Opcode::XLoad16LeU32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O32 { .. } = row;
        self.queue(
            Opcode::XLoad16LeS32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO32 { .. } = row;
        self.queue(
            Opcode::XLoad32LeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO32 { .. } = row;
        self.queue(
            Opcode::XLoad64LeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore8O32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32Z { .. } = row;
        self.queue(
            Opcode::XLoad8U32Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32Z { .. } = row;
        self.queue(
            Opcode::XLoad8S32Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32Z { .. } = row;
        self.queue(
            Opcode::XLoad16LeU32Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32Z { .. } = row;
        self.queue(
            Opcode::XLoad16LeS32Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeZ { .. } = row;
        self.queue(
            Opcode::XLoad32LeZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeZ { .. } = row;
        self.queue(
            Opcode::XLoad64LeZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore8Z,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8U32G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8S32G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeU32G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeS32G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeG32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad64LeG32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore8G32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore16LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore32LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore64LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8U32G32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8S32G32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeU32G32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeS32G32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeG32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad64LeG32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore8G32Bne,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore16LeG32Bne,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore32LeG32Bne,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore64LeG32Bne,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PushFrame { .. } = row;
        self.queue(Opcode::PushFrame, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PopFrame { .. } = row;
        self.queue(Opcode::PopFrame, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        row: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let Some(word) = carried(FrameSave {
            extent_bytes: row.extent.map_or(0, NonZeroU32::get),
            preserved_mask: row.preserved,
        }) else {
            bail!(
                InvalidInput,
                "a frame row carries an extent or preserved set wider than its word"
            )
        };
        self.queue(Opcode::PushFrameSave, &[&word.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        row: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let Some(word) = carried(FrameSave {
            extent_bytes: row.extent.map_or(0, NonZeroU32::get),
            preserved_mask: row.preserved,
        }) else {
            bail!(
                InvalidInput,
                "a frame row carries an extent or preserved set wider than its word"
            )
        };
        self.queue(Opcode::PopFrameRestore, &[&word.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackAlloc32 { .. } = row;
        self.queue(
            Opcode::StackAlloc32,
            &[&row.word.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackFree32 { .. } = row;
        self.queue(Opcode::StackFree32, &[&row.word.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext8 { .. } = row;
        self.queue(
            Opcode::Zext8,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext16 { .. } = row;
        self.queue(
            Opcode::Zext16,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext32 { .. } = row;
        self.queue(
            Opcode::Zext32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext8 { .. } = row;
        self.queue(
            Opcode::Sext8,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext16 { .. } = row;
        self.queue(
            Opcode::Sext16,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext32 { .. } = row;
        self.queue(
            Opcode::Sext32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs32 { .. } = row;
        self.queue(
            Opcode::XAbs32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs64 { .. } = row;
        self.queue(
            Opcode::XAbs64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XDiv32S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XDiv64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XDiv32U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XDiv64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XRem32S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XRem64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XRem32U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XRem64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBand32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S8 { .. } = row;
        self.queue(
            Opcode::Xband32S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S32 { .. } = row;
        self.queue(
            Opcode::Xband32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBand64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S8 { .. } = row;
        self.queue(
            Opcode::Xband64S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S32 { .. } = row;
        self.queue(
            Opcode::Xband64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBor32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S8 { .. } = row;
        self.queue(
            Opcode::Xbor32S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S32 { .. } = row;
        self.queue(
            Opcode::Xbor32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBor64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S8 { .. } = row;
        self.queue(
            Opcode::Xbor64S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S32 { .. } = row;
        self.queue(
            Opcode::Xbor64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBxor32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S8 { .. } = row;
        self.queue(
            Opcode::Xbxor32S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S32 { .. } = row;
        self.queue(
            Opcode::Xbxor32S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XBxor64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S8 { .. } = row;
        self.queue(
            Opcode::Xbxor64S8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S32 { .. } = row;
        self.queue(
            Opcode::Xbxor64S32,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot32 { .. } = row;
        self.queue(
            Opcode::XBnot32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot64 { .. } = row;
        self.queue(
            Opcode::XBnot64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmin32U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmin32S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmax32U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmax32S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmin64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmin64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmax64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Xmax64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect32 { .. } = row;
        self.queue(
            Opcode::XSelect32,
            &[&[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect64 { .. } = row;
        self.queue(
            Opcode::XSelect64,
            &[&[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        row: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = row.site;
        self.queue(Opcode::Trap, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        row: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::CallIndirectHost { .. } = row;
        let instruction = self.pending.len();
        let descriptor = ::polyasm_format::syscall::by_id(row.syscall)
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "syscall {} is not registered", row.syscall
                )
            })?;
        self.queue(
            Opcode::CallIndirectHost,
            &[&row.syscall.to_le_bytes()],
            Vec::new(),
        );
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::HostCall8,
            name: descriptor.name().into(),
            operand: 0,
            target: RelocationTarget::Syscall,
            target_index: u32::from(row.syscall),
            target_offset: 0,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpcadd { .. } = row;
        self.queue(
            Opcode::Xpcadd,
            &[&[row.into.register.number()], &row.address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovFp { .. } = row;
        self.queue(
            Opcode::XmovFp,
            &[&[row.into.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovLr { .. } = row;
        self.queue(
            Opcode::XmovLr,
            &[&[row.into.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Bswap16,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap32 { .. } = row;
        self.queue(
            Opcode::Bswap32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap64 { .. } = row;
        self.queue(
            Opcode::Bswap64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(
            Opcode::Xadd32UoverflowTrap,
            &[&packed.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(
            Opcode::Xadd64UoverflowTrap,
            &[&packed.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        row: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XMulHi64S, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        row: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::XMulHi64U, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask32 { .. } = row;
        self.queue(
            Opcode::Xbmask32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask64 { .. } = row;
        self.queue(
            Opcode::Xbmask64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeU32O32 { .. } = row;
        self.queue(
            Opcode::XLoad16BeU32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeS32O32 { .. } = row;
        self.queue(
            Opcode::XLoad16BeS32O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeO32 { .. } = row;
        self.queue(
            Opcode::XLoad32BeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64BeO32 { .. } = row;
        self.queue(
            Opcode::XLoad64BeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32BeO32 { .. } = row;
        self.queue(
            Opcode::Fload32BeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64BeO32 { .. } = row;
        self.queue(
            Opcode::Fload64BeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore32BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore64BeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeO32 { .. } = row;
        self.queue(
            Opcode::Fload32LeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeO32 { .. } = row;
        self.queue(
            Opcode::Fload64LeO32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore32LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore64LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeO64 { .. } = row;
        self.queue(
            Opcode::Fload32LeO64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeO64 { .. } = row;
        self.queue(
            Opcode::Fload64LeO64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore32LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore64LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeZ { .. } = row;
        self.queue(
            Opcode::Fload32LeZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeZ { .. } = row;
        self.queue(
            Opcode::Fload64LeZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore32LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fstore64LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::Fload32LeG32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::Fload64LeG32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::Fstore32LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::Fstore64LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128O32 { .. } = row;
        self.queue(
            Opcode::VLoad128O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Vstore128LeO32,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128Z { .. } = row;
        self.queue(
            Opcode::VLoad128Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Vstore128LeZ,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::VLoad128G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::Vstore128LeG32,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmov { .. } = row;
        self.queue(
            Opcode::Fmov,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vmov { .. } = row;
        self.queue(
            Opcode::Vmov,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat32 { .. } = row;
        self.queue(
            Opcode::BitcastIntFromFloat32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat64 { .. } = row;
        self.queue(
            Opcode::BitcastIntFromFloat64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt32 { .. } = row;
        self.queue(
            Opcode::BitcastFloatFromInt32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt64 { .. } = row;
        self.queue(
            Opcode::BitcastFloatFromInt64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst32 { .. } = row;
        self.queue(
            Opcode::FConst32,
            &[&[row.into.register.number()], &row.value.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst64 { .. } = row;
        self.queue(
            Opcode::FConst64,
            &[&[row.into.register.number()], &row.immediate.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq32 { .. } = row;
        self.queue(
            Opcode::Feq32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq32 { .. } = row;
        self.queue(
            Opcode::Fneq32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt32 { .. } = row;
        self.queue(
            Opcode::Flt32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq32 { .. } = row;
        self.queue(
            Opcode::Flteq32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq64 { .. } = row;
        self.queue(
            Opcode::Feq64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq64 { .. } = row;
        self.queue(
            Opcode::Fneq64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt64 { .. } = row;
        self.queue(
            Opcode::Flt64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq64 { .. } = row;
        self.queue(
            Opcode::Flteq64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect32 { .. } = row;
        self.queue(
            Opcode::FSelect32,
            &[&[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect64 { .. } = row;
        self.queue(
            Opcode::FSelect64,
            &[&[
                row.into.register.number(),
                row.condition.register.number(),
                row.if_true.register.number(),
                row.if_false.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromF64 { .. } = row;
        self.queue(
            Opcode::F32FromF64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromF32 { .. } = row;
        self.queue(
            Opcode::F64FromF32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32S { .. } = row;
        self.queue(
            Opcode::F32FromX32S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32U { .. } = row;
        self.queue(
            Opcode::F32FromX32U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64S { .. } = row;
        self.queue(
            Opcode::F32FromX64S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64U { .. } = row;
        self.queue(
            Opcode::F32FromX64U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32S { .. } = row;
        self.queue(
            Opcode::F64FromX32S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32U { .. } = row;
        self.queue(
            Opcode::F64FromX32U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64S { .. } = row;
        self.queue(
            Opcode::F64FromX64S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64U { .. } = row;
        self.queue(
            Opcode::F64FromX64U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32S { .. } = row;
        self.queue(
            Opcode::X32FromF32S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32U { .. } = row;
        self.queue(
            Opcode::X32FromF32U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64S { .. } = row;
        self.queue(
            Opcode::X32FromF64S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64U { .. } = row;
        self.queue(
            Opcode::X32FromF64U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32S { .. } = row;
        self.queue(
            Opcode::X64FromF32S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32U { .. } = row;
        self.queue(
            Opcode::X64FromF32U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64S { .. } = row;
        self.queue(
            Opcode::X64FromF64S,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64U { .. } = row;
        self.queue(
            Opcode::X64FromF64U,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32SSat { .. } = row;
        self.queue(
            Opcode::X32FromF32SSat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32USat { .. } = row;
        self.queue(
            Opcode::X32FromF32USat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64SSat { .. } = row;
        self.queue(
            Opcode::X32FromF64SSat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64USat { .. } = row;
        self.queue(
            Opcode::X32FromF64USat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32SSat { .. } = row;
        self.queue(
            Opcode::X64FromF32SSat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32USat { .. } = row;
        self.queue(
            Opcode::X64FromF32USat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64SSat { .. } = row;
        self.queue(
            Opcode::X64FromF64SSat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64USat { .. } = row;
        self.queue(
            Opcode::X64FromF64USat,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        row: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::FCopySign32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        row: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::FCopySign64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fadd32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fsub32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fmul32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fdiv32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fmaximum32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fminimum32, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc32 { .. } = row;
        self.queue(
            Opcode::Ftrunc32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor32 { .. } = row;
        self.queue(
            Opcode::Ffloor32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil32 { .. } = row;
        self.queue(
            Opcode::Fceil32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest32 { .. } = row;
        self.queue(
            Opcode::Fnearest32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt32 { .. } = row;
        self.queue(
            Opcode::Fsqrt32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fexp32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fexp64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Flog32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Flog64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fsin32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fsin64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fcos32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fcos64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Ftanh32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Ftanh64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Ferf32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Ferf64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fround32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fround64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fpow32,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Fpow64,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F32FromF16,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F32FromBf16,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F32FromF8E4m3,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F32FromF8E5m2,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F16FromF32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::Bf16FromF32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F8E4m3FromF32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::F8E5m2FromF32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg32 { .. } = row;
        self.queue(
            Opcode::Fneg32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs32 { .. } = row;
        self.queue(
            Opcode::Fabs32,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fadd64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fsub64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fmul64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fdiv64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fmaximum64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let into = u16::from(row.into.register.number());
        let lhs = u16::from(row.lhs.register.number());
        let rhs = u16::from(row.rhs.register.number());
        let packed = into
            | (lhs << PACKED_REGISTER_BITS)
            | (rhs << (PACKED_REGISTER_BITS * 2));
        self.queue(Opcode::Fminimum64, &[&packed.to_le_bytes()], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc64 { .. } = row;
        self.queue(
            Opcode::Ftrunc64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor64 { .. } = row;
        self.queue(
            Opcode::Ffloor64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil64 { .. } = row;
        self.queue(
            Opcode::Fceil64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest64 { .. } = row;
        self.queue(
            Opcode::Fnearest64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt64 { .. } = row;
        self.queue(
            Opcode::Fsqrt64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg64 { .. } = row;
        self.queue(
            Opcode::Fneg64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs64 { .. } = row;
        self.queue(
            Opcode::Fabs64,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        row: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vconst128 { .. } = row;
        self.queue(
            Opcode::Vconst128,
            &[&[row.into.register.number()], &row.value.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8SZ { .. } = row;
        self.queue(
            Opcode::VLoad8x8SZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8UZ { .. } = row;
        self.queue(
            Opcode::VLoad8x8UZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeSZ { .. } = row;
        self.queue(
            Opcode::VLoad16x4LeSZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeUZ { .. } = row;
        self.queue(
            Opcode::VLoad16x4LeUZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeSZ { .. } = row;
        self.queue(
            Opcode::VLoad32x2LeSZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeUZ { .. } = row;
        self.queue(
            Opcode::VLoad32x2LeUZ,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV8x16 { .. } = row;
        self.queue(
            Opcode::XExtractV8x16,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV16x8 { .. } = row;
        self.queue(
            Opcode::XExtractV16x8,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV32x4 { .. } = row;
        self.queue(
            Opcode::XExtractV32x4,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV64x2 { .. } = row;
        self.queue(
            Opcode::XExtractV64x2,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV32x4 { .. } = row;
        self.queue(
            Opcode::FExtractV32x4,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV64x2 { .. } = row;
        self.queue(
            Opcode::FExtractV64x2,
            &[
                &[row.into.register.number(), row.from.register.number()],
                &row.immediate.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX8 { .. } = row;
        self.queue(
            Opcode::VInsertX8,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX16 { .. } = row;
        self.queue(
            Opcode::VInsertX16,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX32 { .. } = row;
        self.queue(
            Opcode::VInsertX32,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX64 { .. } = row;
        self.queue(
            Opcode::VInsertX64,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF32 { .. } = row;
        self.queue(
            Opcode::VInsertF32,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF64 { .. } = row;
        self.queue(
            Opcode::VInsertF64,
            &[
                &[
                    row.into.register.number(),
                    row.from.register.number(),
                    row.lane_source.register.number(),
                ],
                &row.lane.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        row: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VShuffle { .. } = row;
        self.queue(
            Opcode::VShuffle,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd128 { .. } = row;
        self.queue(
            Opcode::Xadd128,
            &[&[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs_low.register.number(),
                row.lhs_high.register.number(),
                row.rhs_low.register.number(),
                row.rhs_high.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub128 { .. } = row;
        self.queue(
            Opcode::Xsub128,
            &[&[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs_low.register.number(),
                row.lhs_high.register.number(),
                row.rhs_low.register.number(),
                row.rhs_high.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64S { .. } = row;
        self.queue(
            Opcode::Xwidemul64S,
            &[&[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64U { .. } = row;
        self.queue(
            Opcode::Xwidemul64U,
            &[&[
                row.into_low.register.number(),
                row.into_high.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI8 { .. } = row;
        self.queue(
            Opcode::AtomicLoadI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Little { .. } = row;
        self.queue(
            Opcode::AtomicLoadI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Big { .. } = row;
        self.queue(
            Opcode::AtomicLoadI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Little { .. } = row;
        self.queue(
            Opcode::AtomicLoadI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Big { .. } = row;
        self.queue(
            Opcode::AtomicLoadI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Little { .. } = row;
        self.queue(
            Opcode::AtomicLoadI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Big { .. } = row;
        self.queue(
            Opcode::AtomicLoadI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI8 { .. } = row;
        self.queue(
            Opcode::AtomicStoreI8,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Little { .. } = row;
        self.queue(
            Opcode::AtomicStoreI16Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Big { .. } = row;
        self.queue(
            Opcode::AtomicStoreI16Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Little { .. } = row;
        self.queue(
            Opcode::AtomicStoreI32Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Big { .. } = row;
        self.queue(
            Opcode::AtomicStoreI32Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Little { .. } = row;
        self.queue(
            Opcode::AtomicStoreI64Little,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Big { .. } = row;
        self.queue(
            Opcode::AtomicStoreI64Big,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI8 { .. } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        row:
            &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI16Little {
            ..
        } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI16Big { .. } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        row:
            &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI32Little {
            ..
        } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI32Big { .. } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        row:
            &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI64Little {
            ..
        } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI64Big { .. } = row;
        self.queue(
            Opcode::AtomicCompareAndSwapI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI8 { .. } = row;
        self.queue(
            Opcode::AtomicAddI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Little { .. } = row;
        self.queue(
            Opcode::AtomicAddI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Big { .. } = row;
        self.queue(
            Opcode::AtomicAddI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Little { .. } = row;
        self.queue(
            Opcode::AtomicAddI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Big { .. } = row;
        self.queue(
            Opcode::AtomicAddI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Little { .. } = row;
        self.queue(
            Opcode::AtomicAddI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Big { .. } = row;
        self.queue(
            Opcode::AtomicAddI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI8 { .. } = row;
        self.queue(
            Opcode::AtomicSubI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Little { .. } = row;
        self.queue(
            Opcode::AtomicSubI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Big { .. } = row;
        self.queue(
            Opcode::AtomicSubI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Little { .. } = row;
        self.queue(
            Opcode::AtomicSubI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Big { .. } = row;
        self.queue(
            Opcode::AtomicSubI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Little { .. } = row;
        self.queue(
            Opcode::AtomicSubI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Big { .. } = row;
        self.queue(
            Opcode::AtomicSubI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI8 { .. } = row;
        self.queue(
            Opcode::AtomicAndI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Little { .. } = row;
        self.queue(
            Opcode::AtomicAndI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Big { .. } = row;
        self.queue(
            Opcode::AtomicAndI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Little { .. } = row;
        self.queue(
            Opcode::AtomicAndI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Big { .. } = row;
        self.queue(
            Opcode::AtomicAndI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Little { .. } = row;
        self.queue(
            Opcode::AtomicAndI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Big { .. } = row;
        self.queue(
            Opcode::AtomicAndI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI8 { .. } = row;
        self.queue(
            Opcode::AtomicNandI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Little { .. } = row;
        self.queue(
            Opcode::AtomicNandI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Big { .. } = row;
        self.queue(
            Opcode::AtomicNandI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Little { .. } = row;
        self.queue(
            Opcode::AtomicNandI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Big { .. } = row;
        self.queue(
            Opcode::AtomicNandI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Little { .. } = row;
        self.queue(
            Opcode::AtomicNandI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Big { .. } = row;
        self.queue(
            Opcode::AtomicNandI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI8 { .. } = row;
        self.queue(
            Opcode::AtomicOrI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Little { .. } = row;
        self.queue(
            Opcode::AtomicOrI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Big { .. } = row;
        self.queue(
            Opcode::AtomicOrI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Little { .. } = row;
        self.queue(
            Opcode::AtomicOrI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Big { .. } = row;
        self.queue(
            Opcode::AtomicOrI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Little { .. } = row;
        self.queue(
            Opcode::AtomicOrI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Big { .. } = row;
        self.queue(
            Opcode::AtomicOrI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI8 { .. } = row;
        self.queue(
            Opcode::AtomicXorI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Little { .. } = row;
        self.queue(
            Opcode::AtomicXorI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Big { .. } = row;
        self.queue(
            Opcode::AtomicXorI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Little { .. } = row;
        self.queue(
            Opcode::AtomicXorI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Big { .. } = row;
        self.queue(
            Opcode::AtomicXorI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Little { .. } = row;
        self.queue(
            Opcode::AtomicXorI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Big { .. } = row;
        self.queue(
            Opcode::AtomicXorI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI8 { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Little { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Big { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Little { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Big { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Little { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Big { .. } = row;
        self.queue(
            Opcode::AtomicExchangeI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI8 { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMinI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI8 { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Little { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Big { .. } = row;
        self.queue(
            Opcode::AtomicSignedMaxI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI8 { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI16Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI16Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI32Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI32Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI64Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI64Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMinI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI8 { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI8,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI16Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI16Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI16Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI16Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI32Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI32Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI32Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI32Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI64Little { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI64Little,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI64Big { .. } = row;
        self.queue(
            Opcode::AtomicUnsignedMaxI64Big,
            &[
                &[row.into.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.operand.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicFence { .. } = row;
        self.queue(Opcode::AtomicFence, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X128 { .. } = row;
        self.queue(
            Opcode::VectorSplat8X128,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX128 { .. } = row;
        self.queue(
            Opcode::VectorLoadX128,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::VectorStoreX128,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X128 { .. } = row;
        self.queue(
            Opcode::VectorCompareEq8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX128 { .. } = row;
        self.queue(
            Opcode::VectorAndX128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX128 { .. } = row;
        self.queue(
            Opcode::VectorOrX128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X128 { .. } = row;
        self.queue(
            Opcode::VectorBitmask8X128,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X128 { .. } = row;
        self.queue(
            Opcode::VectorSwizzle8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X128 { .. } = row;
        self.queue(
            Opcode::VectorShiftLeft8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        row:
            &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X128 {
            ..
        } = row;
        self.queue(
            Opcode::VectorShiftRightUnsigned8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X128 { .. } =
            row;
        self.queue(
            Opcode::VectorShiftRightSigned8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X128 { .. } = row;
        self.queue(
            Opcode::VectorShuffle8X128,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlt8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlt8X128 { .. } = row;
        self.queue(
            Opcode::VectorCompareSlt8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlteq8X128 { .. } = row;
        self.queue(
            Opcode::VectorCompareSlteq8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlt8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlt8X128 { .. } = row;
        self.queue(
            Opcode::VectorCompareUlt8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlteq8X128 { .. } = row;
        self.queue(
            Opcode::VectorCompareUlteq8X128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X256 { .. } = row;
        self.queue(
            Opcode::VectorSplat8X256,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX256 { .. } = row;
        self.queue(
            Opcode::VectorLoadX256,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::VectorStoreX256,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X256 { .. } = row;
        self.queue(
            Opcode::VectorCompareEq8X256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX256 { .. } = row;
        self.queue(
            Opcode::VectorAndX256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX256 { .. } = row;
        self.queue(
            Opcode::VectorOrX256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X256 { .. } = row;
        self.queue(
            Opcode::VectorBitmask8X256,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X256 { .. } = row;
        self.queue(
            Opcode::VectorSwizzle8X256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X256 { .. } = row;
        self.queue(
            Opcode::VectorShiftLeft8X256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        row:
            &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X256 {
            ..
        } = row;
        self.queue(
            Opcode::VectorShiftRightUnsigned8X256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X256 { .. } =
            row;
        self.queue(
            Opcode::VectorShiftRightSigned8X256,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X256 { .. } = row;
        self.queue(
            Opcode::VectorShuffle8X256,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X512 { .. } = row;
        self.queue(
            Opcode::VectorSplat8X512,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX512 { .. } = row;
        self.queue(
            Opcode::VectorLoadX512,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::VectorStoreX512,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X512 { .. } = row;
        self.queue(
            Opcode::VectorCompareEq8X512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX512 { .. } = row;
        self.queue(
            Opcode::VectorAndX512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX512 { .. } = row;
        self.queue(
            Opcode::VectorOrX512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X512 { .. } = row;
        self.queue(
            Opcode::VectorBitmask8X512,
            &[&[row.into.register.number(), row.from.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X512 { .. } = row;
        self.queue(
            Opcode::VectorSwizzle8X512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X512 { .. } = row;
        self.queue(
            Opcode::VectorShiftLeft8X512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        row:
            &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X512 {
            ..
        } = row;
        self.queue(
            Opcode::VectorShiftRightUnsigned8X512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X512 { .. } =
            row;
        self.queue(
            Opcode::VectorShiftRightSigned8X512,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X512 { .. } = row;
        self.queue(
            Opcode::VectorShuffle8X512,
            &[
                &[
                    row.into.register.number(),
                    row.lhs.register.number(),
                    row.rhs.register.number(),
                ],
                &row.mask.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O64 { .. } = row;
        self.queue(
            Opcode::XLoad8U32O64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O64 { .. } = row;
        self.queue(
            Opcode::XLoad8S32O64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O64 { .. } = row;
        self.queue(
            Opcode::XLoad16LeU32O64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O64 { .. } = row;
        self.queue(
            Opcode::XLoad16LeS32O64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO64 { .. } = row;
        self.queue(
            Opcode::XLoad32LeO64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO64 { .. } = row;
        self.queue(
            Opcode::XLoad64LeO64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore8O64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64LeO64,
            &[
                &[row.base.register.number()],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8U32G64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad8S32G64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeU32G64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad16LeS32G64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeG64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad64LeG64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore8G64,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore16LeG64,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore32LeG64,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XStore64LeG64,
            &[&address.to_le_bytes(), &[row.value.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O32 { .. } = row;
        self.queue(
            Opcode::XLoad32LeS64O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64Z { .. } = row;
        self.queue(
            Opcode::XLoad32LeS64Z,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeS64G32,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeS64G32Bne,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O64 { .. } = row;
        self.queue(
            Opcode::XLoad32LeS64O64,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let Ok(displacement) = u16::try_from(row.displacement) else {
            bail!(InvalidInput, "a guarded displacement exceeds its word")
        };
        let Some(address) = (GuardedRegisters {
            address: row.address.register,
            base: row.memory.register,
            bound: row.bound.register,
        })
        .into_word(displacement) else {
            bail!(InvalidInput, "a guarded address exceeds its word")
        };
        self.queue(
            Opcode::XLoad32LeS64G64,
            &[&[row.value.register.number()], &address.to_le_bytes()],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeS64O32 { .. } = row;
        self.queue(
            Opcode::XLoad32BeS64O32,
            &[
                &[row.value.register.number(), row.base.register.number()],
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorXorX128 { .. } = row;
        self.queue(
            Opcode::VectorXorX128,
            &[&[
                row.into.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X32 { .. } = row;
        self.queue(
            Opcode::XLoad8U32X32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X32 { .. } = row;
        self.queue(
            Opcode::XLoad8S32X32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X32 { .. } = row;
        self.queue(
            Opcode::XLoad16LeU32X32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X32 { .. } = row;
        self.queue(
            Opcode::XLoad16LeS32X32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX32 { .. } = row;
        self.queue(
            Opcode::XLoad32LeX32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX32 { .. } = row;
        self.queue(
            Opcode::XLoad64LeX32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X32 { .. } = row;
        self.queue(
            Opcode::XLoad32LeS64X32,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore8X32,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16LeX32,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32LeX32,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64LeX32,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X64 { .. } = row;
        self.queue(
            Opcode::XLoad8U32X64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X64 { .. } = row;
        self.queue(
            Opcode::XLoad8S32X64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X64 { .. } = row;
        self.queue(
            Opcode::XLoad16LeU32X64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X64 { .. } = row;
        self.queue(
            Opcode::XLoad16LeS32X64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX64 { .. } = row;
        self.queue(
            Opcode::XLoad32LeX64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX64 { .. } = row;
        self.queue(
            Opcode::XLoad64LeX64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X64 { .. } = row;
        self.queue(
            Opcode::XLoad32LeS64X64,
            &[
                &[
                    row.value.register.number(),
                    row.base.register.number(),
                    row.index.register.number(),
                ],
                &row.scale.to_le_bytes(),
                &row.displacement.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore8X64,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore16LeX64,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore32LeX64,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XStore64LeX64,
            &[
                &[
                    row.base.register.number(),
                    row.index.register.number(),
                    row.scale,
                ],
                &row.displacement.to_le_bytes(),
                &[row.value.register.number()],
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XSpill64,
            &[
                &[row.value.register.number()],
                &row.slot.index.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        row: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::XRestore64,
            &[
                &[row.answer.register.number()],
                &row.slot.index.to_le_bytes(),
            ],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCopy { .. } = row;
        self.queue(
            Opcode::MemoryCopy,
            &[&[
                row.destination.register.number(),
                row.source.register.number(),
                row.count.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryMove { .. } = row;
        self.queue(
            Opcode::MemoryMove,
            &[&[
                row.destination.register.number(),
                row.source.register.number(),
                row.count.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        row: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemorySet { .. } = row;
        self.queue(
            Opcode::MemorySet,
            &[&[
                row.destination.register.number(),
                row.fill.register.number(),
                row.count.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCompare { .. } = row;
        self.queue(
            Opcode::MemoryCompare,
            &[&[
                row.answer.register.number(),
                row.lhs.register.number(),
                row.rhs.register.number(),
                row.count.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::MemoryCopy8,
            &[&[
                row.destination.register.number(),
                row.source.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::MemoryCopy64,
            &[&[
                row.destination.register.number(),
                row.source.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        row: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::DataAddress,
            &[
                &[row.into.register.number()],
                &row.target_index.to_le_bytes(),
                &row.target_offset.to_le_bytes(),
            ],
            Vec::new(),
        );
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::Absolute32,
            name: String::new(),
            operand: 1,
            target: RelocationTarget::Data,
            target_index: row.target_index,
            target_offset: row.target_offset,
        });
        Ok(())
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        row: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.queue(
            Opcode::FunctionAddress,
            &[
                &[row.into.register.number()],
                &row.target_index.to_le_bytes(),
                &row.target_offset.to_le_bytes(),
            ],
            Vec::new(),
        );
        self.sites.push(Site {
            instruction,
            kind: RelocationKind::Absolute32,
            name: String::new(),
            operand: 1,
            target: RelocationTarget::Function,
            target_index: row.target_index,
            target_offset: row.target_offset,
        });
        Ok(())
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        row: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::EpipeRunHost,
            &[&[
                row.answer.register.number(),
                row.return_slot.register.number(),
                row.command_pointer.register.number(),
                row.command_length.register.number(),
            ]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::RuntimeWorkRead,
            &[&[row.answer.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::RuntimeWorkAbort,
            &[&[row.target.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        self.queue(
            Opcode::RuntimeWorkWake,
            &[&[row.target.register.number()]],
            Vec::new(),
        );
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkWakeCurrent { .. } = row;
        self.queue(Opcode::RuntimeWorkWakeCurrent, &[], Vec::new());
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketDataLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketMacLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketMacLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad8Abs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.displacement.cast_unsigned()),
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad8Ind,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad16BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketNetworkLoad32BeInd,
            operand: Some(row.offset.register),
        })
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataStart,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: None,
            context: row.context.register,
            opcode: Opcode::PacketDataEnd,
            operand: None,
        })
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        self.packet(PacketRow {
            answer: row.answer.register,
            constant: Some(row.length),
            context: row.start.register,
            opcode: Opcode::PacketDataRange,
            operand: Some(row.end.register),
        })
    }

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        <PolyasmMachine<{ REGISTER_LIMIT }, 0, 0> as Emitter>::select(
            &PolyasmMachine::default(),
            selecting,
        )
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        <PolyasmMachine<{ REGISTER_LIMIT }, 0, 0> as Emitter>::finish(
            &PolyasmMachine::default(),
            finishing,
        )
    }

    #[inline]
    fn open(&mut self, _record: u32) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        self.pending.iter().filter(|row| !row.retracted).try_fold(
            0_usize,
            |written, row| {
                written
                    .checked_add(usize::from(self.operand_offset))
                    .and_then(|written| written.checked_add(row.operands.len()))
                    .ok_or_else(|| {
                        error!(InvalidInput, "a body code size overflows")
                    })
            },
        )
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
        let label = self.target_label(step)?;
        self.bind(label)
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "this body cannot place record {} on {:?}",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let _ = trapped;
        self.queue(Opcode::Trap, &[], Vec::new());
        Ok(())
    }
}
