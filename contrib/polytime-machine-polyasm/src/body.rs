//! Building one record's instruction stream, the way a frontend builds one.
//!
//! A body is emitted forward, with a branch naming a label and never a
//! byte, and the labels are bound once at the end. Nothing here knows what
//! any source language is: it is the encoding half, and it is one of the two
//! places in this crate that writes an operand byte.
//!
//! # Why there are two encoders here and not one
//!
//! They are driven from opposite directions and neither shape serves the
//! other. [`crate::emit`] is driven by a backend through
//! [`::polytime_core::machine::Machine`]: one directive at a time, targets
//! named as step ordinals the backend already counted, into a const-generic
//! arena, allocating nothing, because a machine can be hardware. This one is
//! driven by a frontend that is still lowering: it hands out labels before it
//! knows where they land, names a relocation against a *symbol* it has not
//! placed, and reorders nothing, and it may allocate, because a frontend
//! reading a source file already has a heap.
//!
//! What they share is where they end: both answer something
//! [`crate::image`] turns into a `.poly`, and both are validated by
//! [`InstructionStream::new`] before a byte of container is written.
//!
//! # Why the check is at the push and not only at the encoder
//!
//! [`Body::push`] refuses an operand shape the ISA has no room for at the
//! point the instruction is selected, naming the opcode. That is what makes
//! a wrong operand layout findable: the encoder would refuse the same body
//! later, but by then the selection that chose it is gone. It has caught two
//! encoding bugs that reading could not.
//!
//! This is where the design puts it. A frontend stops at PolyASM operations
//! and registers; encoding, instruction validation, register mapping, frame
//! layout and byte output are the machine's. So the LLVM frontend emits
//! through this rather than carrying a copy of it.

use ::alloc::{string::String, vec::Vec};
use ::core::num::NonZeroU32;

use ::polyasm_format::{
    access::GuardedRegisters,
    executable::{
        InstructionRecord, InstructionStream, Opcode, OperandSite,
        PACKED_REGISTER_BITS, PACKED_SHIFT_AMOUNT_MASK, Relocation,
        RelocationKind, RelocationTarget,
    },
    ir::Request,
    saved::{FrameSave, carried},
    written::{Written, written},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::{Calling, Environment},
    machine::{Called, Emitter, Finishing, Labeled, Selecting, Trapped},
};
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::{
    consts::{DISPLACEMENT_BYTES, RECORD_NAME_BYTES, REGISTER_LIMIT},
    emit::PolyasmMachine,
    select::Selected,
};

/// One emitted instruction whose branch target may still be a label.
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

/// One relocation named against an operand this body has not yet placed.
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
/// exactly the callee-saved registers it destroys. Which those are is not
/// known while the prologue is being written — the first row of the body is
/// emitted before the register that decides the promise has been handed to
/// anything — so the frontend writes what it can and comes back.
///
/// The alternative is to select the body twice and tell the second selection
/// what the first destroyed, and that answers a promise about another body:
/// two selections of one function are not the same function twice. This is
/// one selection, read after it finished.
///
/// The word is four bytes and stays four bytes, so nothing this moves can
/// change where any other row lands.
pub struct FrameWord {
    /// Which pushed row is written again, as [`Body::position`] answered it.
    pub at: usize,
    /// The word that row is to carry instead of the one it was pushed with.
    pub carried: u32,
}

/// One already-pushed row the body takes back before it closes.
///
/// A prologue that promises nothing is a prologue with no row in it, and a
/// row carrying an empty promise is not the same thing: it is a step a
/// machine performs, and a leaf body that saves nothing and allocates nothing
/// pays two of them, one at each end. So the emptiness is answered by the
/// row's absence.
///
/// The row keeps its position and contributes nothing. See [`Pending`] for
/// why it is not removed.
pub struct Retracted {
    /// Which pushed row is taken back, as [`Body::position`] answered it.
    pub at: usize,
}

/// One record's instructions, in emission order.
pub struct Body {
    labels: Vec<Option<usize>>,
    linear: [u8; 0],
    operand_offset: u16,
    pending: Vec<Pending>,
    call_requests: Vec<(usize, Request)>,
    registers: [u64; REGISTER_LIMIT as usize],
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
            registers: [0; REGISTER_LIMIT as usize],
            sites: Vec::new(),
        }
    }

    /// Reserves a label a branch may name before its target is emitted.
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

    #[inline]
    fn target_label(&mut self, target: u32) -> Result<usize> {
        let label = usize::try_from(target).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a target does not fit this body's label table"
            )
        })?;
        let length = label.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a target does not fit this body's label table"
            )
        })?;
        if self.labels.len() < length {
            self.labels.resize(length, None);
        }
        Ok(label)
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
    /// there rather than out of the frame owes one proof: that nothing
    /// between the writing and the reading wrote that register. Every
    /// destination this body is handed comes out of the frontend's own
    /// register file, so the file answers for all of them — except the rows
    /// that write registers they do not name, which no file can see.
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
    /// cannot un-ask it.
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
    /// Refuses a position no row stands at, and refuses a row whose operands
    /// are not one four-byte word: a rewrite that changed an operand length
    /// would move every row after it, and every distance already measured
    /// against them.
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
    /// Refuses a position no row stands at. A row already taken back is taken
    /// back again without complaint, because the question the caller asked is
    /// whether the row is gone and it is.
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
                    operands: operands,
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

    const REGISTERS: usize = REGISTER_LIMIT as usize;

    #[inline]
    fn emit_Nop(
        &mut self,
        row: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Nop { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::Nop,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        row: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ret { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::Ret,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        row: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        self.pending.push(Pending {
            opcode: Opcode::Call,
            operands: 0_i32.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.argument0.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Call1,
            operands: operands,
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


    ::polyasm_format::operator_table!(operator_rows);
    #[inline]
    fn emit_Call2(
        &mut self,
        row: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        let mut operands = Vec::with_capacity(6);
        operands.push(row.argument0.register.number());
        operands.push(row.argument1.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Call2,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(7);
        operands.push(row.argument0.register.number());
        operands.push(row.argument1.register.number());
        operands.push(row.argument2.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Call3,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(8);
        operands.push(row.argument0.register.number());
        operands.push(row.argument1.register.number());
        operands.push(row.argument2.register.number());
        operands.push(row.argument3.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Call4,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.target.register.number());
        self.pending.push(Pending {
            opcode: Opcode::CallIndirect,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        row: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        self.pending.push(Pending {
            opcode: Opcode::Jump,
            operands: 0_i32.to_le_bytes().into(),
            patches: Vec::from([Patch {
                at: 0,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(row.condition.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIf,
            operands: operands,
            patches: Vec::from([Patch {
                at: 1,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(5);
        operands.push(row.condition.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfNot,
            operands: operands,
            patches: Vec::from([Patch {
                at: 1,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq32I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult32U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult32U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq32U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq32U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt32U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt32U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq32U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq32U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXeq64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXneq64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslt64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXslteq64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq64I8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult64U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXult64U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq64U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXulteq64U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt64U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt64U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs);
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq64U8,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(9);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq64U32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 5,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let count = u32::try_from(row.arms.len()).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a jump table carries too many arms"
            )
        })?;
        row.arms.first().ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a jump table carries no arm"
            )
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
                    ::wasm_direct_core::error::error!(
                        InvalidInput,
                        "a jump table carries an absent arm"
                    )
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xmov,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        row: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xzero { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xzero,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        row: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xone { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xone,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xconst8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst16 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xconst16,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xconst32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xconst64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xadd32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.landing)?;
        let mut operands = Vec::with_capacity(13);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.by.to_le_bytes());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XaddBrIfXneq32I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 9,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        row: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.landing)?;
        let mut operands = Vec::with_capacity(13);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.by.to_le_bytes());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XaddBrIfXneq64I32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 9,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(5);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xacc32U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(5);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xacc64U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(5);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xand32U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(5);
        operands.push(row.lhs.register.number());
        operands.extend_from_slice(&row.rhs.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xand64U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xadd32U8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xadd32U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xadd64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xadd64U8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xadd64U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.push(row.addend.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xmadd32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.push(row.addend.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xmadd64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsub32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xsub32U8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xsub32U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsub64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xsub64U8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xsub64U32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XMul32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xmul32S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xmul32S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XMul64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xmul64S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xmul64S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xctz32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xctz64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xclz32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xclz64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xpopcnt32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xpopcnt64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xrotl32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xrotl64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xrotr32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xrotr64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshl32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr32S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr32U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshl64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xlowbits32U6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xlowbits64U6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshl32U6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr32SU6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr32UU6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshl64U6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr64SU6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xshr64UU6,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xneg32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xneg64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xeq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xneq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xslt64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xslteq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xult64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xulteq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xeq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xneq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xslt32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xslteq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsgt32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsgteq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xugt32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xugteq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsgt64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xsgteq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xugt64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xugteq64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq32,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgt64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXsgteq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugt64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let label = self.target_label(row.target)?;
        let mut operands = Vec::with_capacity(6);
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::BrIfXugteq64,
            operands: operands,
            patches: Vec::from([Patch {
                at: 2,
                origin: 0,
                label,
            }]),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xult32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xulteq32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeG32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeG32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeG32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeG32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeG32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PushFrame { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::PushFrame,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        row: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PopFrame { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::PopFrame,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::PushFrameSave,
            operands: word.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::PopFrameRestore,
            operands: word.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackAlloc32 { .. } = row;
        let mut operands = Vec::new();
        operands.extend_from_slice(&row.word.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::StackAlloc32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        row: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackFree32 { .. } = row;
        let mut operands = Vec::new();
        operands.extend_from_slice(&row.word.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::StackFree32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Zext8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext16 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Zext16,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Zext32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Sext8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext16 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Sext16,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        row: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Sext32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XAbs32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        row: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XAbs64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XDiv32S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XDiv64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XDiv32U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XDiv64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XRem32S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XRem64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XRem32U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XRem64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBand32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xband32S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xband32S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBand64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xband64S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xband64S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBor32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbor32S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbor32S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBor64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbor64S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbor64S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBxor32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbxor32S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbxor32S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XBxor64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbxor64S8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xbxor64S32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XBnot32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        row: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XBnot64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmin32U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmin32S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmax32U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmax32S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmin64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmin64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmax64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xmax64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.condition.register.number());
        operands.push(row.if_true.register.number());
        operands.push(row.if_false.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XSelect32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.condition.register.number());
        operands.push(row.if_true.register.number());
        operands.push(row.if_false.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XSelect64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        row: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let _ = row.site;
        self.pending.push(Pending {
            opcode: Opcode::Trap,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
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
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "syscall {} is not registered",
                    row.syscall
                )
            })?;
        let mut operands = Vec::new();
        operands.extend_from_slice(&row.syscall.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::CallIndirectHost,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Xpcadd,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovFp { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XmovFp,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        row: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovLr { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XmovLr,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Bswap16,
            operands: ::alloc::vec![
                row.into.register.number(),
                row.from.register.number(),
            ],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Bswap32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        row: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Bswap64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xadd32UoverflowTrap,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Xadd64UoverflowTrap,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XMulHi64S,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::XMulHi64U,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xbmask32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        row: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xbmask64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeU32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16BeU32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeS32O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16BeS32O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64BeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32BeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload32BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64BeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload64BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore32BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore64BeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload32LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeO32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload64LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore32LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore64LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeO64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload32LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeO64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload64LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore32LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore64LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload32LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload64LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore32LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore64LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload32LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Fload64LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore32LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fstore64LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad128O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Vstore128LeO32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad128Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        row: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Vstore128LeZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad128G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Vstore128LeG32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmov { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fmov,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        row: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vmov { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Vmov,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::BitcastIntFromFloat32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastIntFromFloat64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::BitcastIntFromFloat64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::BitcastFloatFromInt32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        row: &::polyasm_format::operands::carried::BitcastFloatFromInt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::BitcastFloatFromInt64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.value.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::FConst32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        row: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::FConst64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Feq32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fneq32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Flt32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Flteq32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Feq64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fneq64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Flt64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Flteq64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.condition.register.number());
        operands.push(row.if_true.register.number());
        operands.push(row.if_false.register.number());
        self.pending.push(Pending {
            opcode: Opcode::FSelect32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        row: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.condition.register.number());
        operands.push(row.if_true.register.number());
        operands.push(row.if_false.register.number());
        self.pending.push(Pending {
            opcode: Opcode::FSelect64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromF64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F32FromF64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromF32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F64FromF32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F32FromX32S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F32FromX32U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F32FromX64S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F32FromX64U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F64FromX32S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F64FromX32U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F64FromX64S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        row: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::F64FromX64U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF32S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF32U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF64S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF64U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF32S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF32U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF64S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF64U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32SSat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF32SSat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32USat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF32USat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64SSat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF64SSat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64USat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X32FromF64USat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32SSat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF32SSat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32USat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF32USat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64SSat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF64SSat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        row: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64USat { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::X64FromF64USat,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::FCopySign32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::FCopySign64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fadd32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fsub32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fmul32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fdiv32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fmaximum32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fminimum32,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Ftrunc32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Ffloor32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fceil32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fnearest32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fsqrt32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fexp32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fexp64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Flog32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        row: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Flog64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fsin32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fsin64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fcos32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fcos64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Ftanh32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Ftanh64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Ferf32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Ferf64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fround32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fround64,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fpow32,
            operands: ::alloc::vec![row.into.register.number(), row.lhs.register.number(), row.rhs.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Fpow64,
            operands: ::alloc::vec![row.into.register.number(), row.lhs.register.number(), row.rhs.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F32FromF16,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F32FromBf16,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F32FromF8E4m3,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        row: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F32FromF8E5m2,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F16FromF32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::Bf16FromF32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F8E4m3FromF32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        row: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::F8E5m2FromF32,
            operands: ::alloc::vec![row.into.register.number(), row.from.register.number()],
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fneg32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fabs32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fadd64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fsub64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fmul64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fdiv64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fmaximum64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::Fminimum64,
            operands: packed.to_le_bytes().into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Ftrunc64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        row: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Ffloor64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fceil64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fnearest64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fsqrt64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fneg64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        row: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Fabs64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        row: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vconst128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.value.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::Vconst128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8SZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad8x8SZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8UZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad8x8UZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeSZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad16x4LeSZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeUZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad16x4LeUZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeSZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad32x2LeSZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        row: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeUZ { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VLoad32x2LeUZ,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV8x16 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XExtractV8x16,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV16x8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XExtractV16x8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV32x4 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XExtractV32x4,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV64x2 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XExtractV64x2,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV32x4 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::FExtractV32x4,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        row: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV64x2 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.extend_from_slice(&row.immediate.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::FExtractV64x2,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertX8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX16 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertX16,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertF32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        row: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        operands.push(row.lane_source.register.number());
        operands.extend_from_slice(&row.lane.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VInsertF64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        row: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VShuffle { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&row.mask.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VShuffle,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into_low.register.number());
        operands.push(row.into_high.register.number());
        operands.push(row.lhs_low.register.number());
        operands.push(row.lhs_high.register.number());
        operands.push(row.rhs_low.register.number());
        operands.push(row.rhs_high.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xadd128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        row: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into_low.register.number());
        operands.push(row.into_high.register.number());
        operands.push(row.lhs_low.register.number());
        operands.push(row.lhs_high.register.number());
        operands.push(row.rhs_low.register.number());
        operands.push(row.rhs_high.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xsub128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64S { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into_low.register.number());
        operands.push(row.into_high.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xwidemul64S,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        row: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64U { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into_low.register.number());
        operands.push(row.into_high.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::Xwidemul64U,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::AtomicLoadI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicStoreI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicCompareAndSwapI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAddI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSubI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicAndI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicNandI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicOrI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicXorI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicExchangeI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicExchangeI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMinI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Little { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicSignedMaxI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMinI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI8 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI8,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI16Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI16Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI16Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI32Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI32Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI32Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI64Little,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI64Big { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.operand.register.number());
        self.pending.push(Pending {
            opcode: Opcode::AtomicUnsignedMaxI64Big,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        row: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicFence { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::AtomicFence,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSplat8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorLoadX128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorStoreX128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareEq8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorAndX128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorOrX128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorBitmask8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSwizzle8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftLeft8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightUnsigned8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightSigned8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&row.mask.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorShuffle8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlt8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlt8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareSlt8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlteq8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareSlteq8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlt8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlt8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareUlt8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlteq8X128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareUlteq8X128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSplat8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorLoadX256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorStoreX256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareEq8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorAndX256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorOrX256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorBitmask8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSwizzle8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftLeft8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightUnsigned8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightSigned8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X256 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&row.mask.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorShuffle8X256,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSplat8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorLoadX512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorStoreX512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorCompareEq8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorCompareEq8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorAndX512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorOrX512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.from.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorBitmask8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorSwizzle8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShiftLeft8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftLeft8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightUnsigned8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorShiftRightSigned8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X512 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.extend_from_slice(&row.mask.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::VectorShuffle8X512,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(6);
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeO64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeG64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeG64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeG64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeG64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.extend_from_slice(&address.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeG64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64Z { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64Z,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64G32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64G32Bne,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64O64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(5);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&address.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64G64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeS64O32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32BeS64O32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        row: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorXorX128 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.into.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        self.pending.push(Pending {
            opcode: Opcode::VectorXorX128,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X32 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8X32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeX32,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8U32X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad8S32X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeU32X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad16LeS32X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad64LeX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X64 { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.value.register.number());
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.extend_from_slice(&row.scale.to_le_bytes());
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XLoad32LeS64X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore8X64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore16LeX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore32LeX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        row: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(8);
        operands.push(row.base.register.number());
        operands.push(row.index.register.number());
        operands.push(row.scale);
        operands.extend_from_slice(&row.displacement.to_le_bytes());
        operands.push(row.value.register.number());
        self.pending.push(Pending {
            opcode: Opcode::XStore64LeX64,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        row: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(3);
        operands.push(row.value.register.number());
        operands.extend_from_slice(&row.slot.index.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XSpill64,
            operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        row: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let mut operands = Vec::with_capacity(3);
        operands.push(row.answer.register.number());
        operands.extend_from_slice(&row.slot.index.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::XRestore64,
            operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCopy { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.destination.register.number());
        operands.push(row.source.register.number());
        operands.push(row.count.register.number());
        self.pending.push(Pending {
            opcode: Opcode::MemoryCopy,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryMove { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.destination.register.number());
        operands.push(row.source.register.number());
        operands.push(row.count.register.number());
        self.pending.push(Pending {
            opcode: Opcode::MemoryMove,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        row: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemorySet { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.destination.register.number());
        operands.push(row.fill.register.number());
        operands.push(row.count.register.number());
        self.pending.push(Pending {
            opcode: Opcode::MemorySet,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCompare { .. } = row;
        let mut operands = Vec::new();
        operands.push(row.answer.register.number());
        operands.push(row.lhs.register.number());
        operands.push(row.rhs.register.number());
        operands.push(row.count.register.number());
        self.pending.push(Pending {
            opcode: Opcode::MemoryCompare,
            operands: operands,
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::MemoryCopy8,
            operands: [
                row.destination.register.number(),
                row.source.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        row: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::MemoryCopy64,
            operands: [
                row.destination.register.number(),
                row.source.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        row: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let instruction = self.pending.len();
        let mut operands = Vec::with_capacity(9);
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.target_index.to_le_bytes());
        operands.extend_from_slice(&row.target_offset.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::DataAddress,
            operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        let mut operands = Vec::with_capacity(9);
        operands.push(row.into.register.number());
        operands.extend_from_slice(&row.target_index.to_le_bytes());
        operands.extend_from_slice(&row.target_offset.to_le_bytes());
        self.pending.push(Pending {
            opcode: Opcode::FunctionAddress,
            operands,
            patches: Vec::new(),
            retracted: false,
        });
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
        self.pending.push(Pending {
            opcode: Opcode::EpipeRunHost,
            operands: [
                row.answer.register.number(),
                row.return_slot.register.number(),
                row.command_pointer.register.number(),
                row.command_length.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::RuntimeWorkRead,
            operands: [row.answer.register.number()].into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::RuntimeWorkAbort,
            operands: [row.target.register.number()].into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::RuntimeWorkWake,
            operands: [row.target.register.number()].into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        row: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkWakeCurrent { .. } = row;
        self.pending.push(Pending {
            opcode: Opcode::RuntimeWorkWakeCurrent,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad8Abs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad16BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad32BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad8Ind,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad16BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketDataLoad32BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad8Abs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad16BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad32BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad8Ind,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad16BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketMacLoad32BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad8Abs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad16BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.displacement.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad32BeAbs,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad8Ind,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad16BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketNetworkLoad32BeInd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
                row.offset.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketDataStart,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        self.pending.push(Pending {
            opcode: Opcode::PacketDataEnd,
            operands: [
                row.answer.register.number(),
                row.context.register.number(),
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        row: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        let [least, low, high, most] = row.length.to_le_bytes();
        self.pending.push(Pending {
            opcode: Opcode::PacketDataRange,
            operands: [
                row.answer.register.number(),
                row.start.register.number(),
                row.end.register.number(),
                least,
                low,
                high,
                most,
            ]
            .into(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        <PolyasmMachine<{ REGISTER_LIMIT as usize }, 0, 0> as Emitter>::select(
            &PolyasmMachine::default(),
            selecting,
        )
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        <PolyasmMachine<{ REGISTER_LIMIT as usize }, 0, 0> as Emitter>::finish(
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
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "a body code size overflows"
                        )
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
        self.pending.push(Pending {
            opcode: Opcode::Trap,
            operands: Vec::new(),
            patches: Vec::new(),
            retracted: false,
        });
        Ok(())
    }
}
