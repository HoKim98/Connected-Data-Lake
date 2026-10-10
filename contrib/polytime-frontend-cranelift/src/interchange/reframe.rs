//! Reframes Cranelift's emitted machine buffer as PolyASM instructions.
//!
//! Cranelift's interchange backend emits a dense byte stream in its own input
//! ISA: one opcode byte, or an escape byte and a two-byte payload, followed by
//! that instruction's operands in that ISA's order. A `.poly` executable
//! differs. It frames every instruction independently, states each frame's
//! operand order in PolyASM's own vocabulary, and addresses a relocation by
//! where the operand byte landed in that framing rather than by where it sat
//! in the buffer.
//!
//! This is the one place that crosses between the two. It walks the buffer,
//! names the PolyASM opcode of each instruction, restates the operands that
//! the two ISAs order differently, and keeps every instruction's source length
//! so that the pc-relative targets Cranelift already computed still land where
//! it said. While it walks it records where each source operand byte moved to,
//! which is what lets a relocation stated against the buffer be restated
//! against the frames. A packet site and a register-instruction call become
//! `polytime-machine-polyasm`'s shared [`PacketRow`] and [`RegisterRow`].
//!
//! # Why a row it takes out still spends its frame
//!
//! The walk removes the settled in-place `Zext32` rows, and it removes the row
//! while keeping the counters the row occupied. A landing Cranelift computed
//! is a displacement from where the instruction sat in *this buffer*, and zero
//! relocations state it: `MachBuffer` resolved every branch of the body before
//! it handed the bytes over, and a jump table's arms are each measured from
//! the byte the arm itself occupies. So the counter space is the buffer's and
//! stays fixed. A shortened body re-encodes and satisfies every check the
//! format makes, and lands every branch that spanned a removed row somewhere
//! else.
//!
//! Giving the removed row's frame to the row in front is what keeps the two
//! apart. `advance` and `operand_offset` grow together, so the frame still
//! covers its operands; `code_size`, every later row's counter, every
//! relocation's `place_offset` and every `SelfFunctionOffset` stay exactly
//! where they were; and the step is gone from the program all the same. It is
//! the shape the memory-call rewrite above already uses, where one source
//! instruction becomes two frames whose advances sum to the source length.
//!
//! A native packet absolute instruction needs six operand bytes, so replacing
//! a five-byte interchange call grows that frame by one counter. `counter::Map`
//! translates every branch landing, jump-table arm and symbolic fixup across
//! those expansions before the settled-row pass runs. The final encoded size
//! equals the translated source size.
//!
//! On `polyasm64` a 128-bit vector access becomes its two eight-byte halves,
//! four rows in place of one: every PolyASM vector access names a 32-bit
//! base, and the guest's stack and upper heap sit past four gibibytes. The
//! four frames cover their operands exactly, and the counters they add past
//! the source frame are expansions of the same map.
//!
//! [`PacketRow`]: ::polytime_machine_polyasm::PacketRow

mod counter;
mod packet;
pub(crate) mod runtime;

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};
use ::polyasm_format::{
    executable::{
        InstructionRecord, InstructionStream, Opcode, OperandSite,
        PACKED_REGISTER_MASK, RelocationKind, STACK_POINTER,
    },
    register::Register,
    result::Result,
    syscall::PointerWidth,
    transfer::{self, Onward},
    width,
    wire::{self, SchemaSlot, WireExtent, WireOperand},
    written::{self, Written},
};
use ::polytime_machine_polyasm::{RegisterRow, SCRATCH};

use ::polyasm::object::{
    Relocation, RelocationTarget,
    vocabulary::{
        INTERCHANGE_ESCAPE, interchange_escaped_opcode, interchange_opcode,
    },
};

use crate::consts::interchange::halves::{
    HALF_BYTES, HIGH_LANE, LANE_REGISTER, LOW_LANE,
};
use crate::consts::interchange::pulley::{
    VBAND128, VBITMASK8X16, VBOR128, VEQ8X16, VLOAD128_O32, VLOAD128_Z, VMOV,
    VSHLI8X16, VSHRI8X16_S, VSHRI8X16_U, VSHUFFLE, VSPLATX8, VSTORE128_LE_O32,
    VSTORE128_LE_Z, VSWIZZLEI8X16,
};

/// One function's machine buffer restated as independently framed PolyASM
/// instructions, holding where each relocated byte moved to.
pub(crate) struct FramedCode {
    /// Where each source operand byte landed, indexed by its source offset.
    operands: Vec<Option<(usize, usize)>>,
    /// Where each host call's one-byte id landed, indexed by the source offset
    /// of the instruction that names it.
    host_calls: Vec<Option<(usize, usize)>>,
    stream: InstructionStream,
    counters: counter::Map,
    /// The relocation offsets of the calls answered by the register row of
    /// the instruction they named.
    library_calls: BTreeSet<u32>,
}

/// One interchange buffer and the target facts needed to frame it.
pub(crate) struct Framing<'a> {
    pub(crate) aliases: &'a BTreeMap<String, String>,
    /// Cranelift's emitted interchange instructions.
    pub(crate) code: &'a [u8],
    /// The pointer width fixed by the PolyASM target triple.
    pub(crate) pointer_width: PointerWidth,
    /// Symbolic fixups stated against `code`.
    pub(crate) relocations: &'a [Relocation],
}

impl FramedCode {
    /// Returns the start PC of the direct call that owns a relocated operand.
    /// A relocation site points inside the call, so its place offset alone
    /// leaves the instruction frame carrying the request unnamed.
    pub(crate) fn direct_call_pc(&self, offset: u32) -> Option<u32> {
        let (record, _) =
            (*self.operands.get(usize::try_from(offset).ok()?)?)?;
        let mut pc = 0_u32;
        let instructions = polyasm_format::executable::instructions(
            self.stream.bytes(),
            self.stream.code_size(),
        )
        .ok()?;
        for (index, instruction) in instructions.enumerate() {
            if index == record {
                return matches!(
                    instruction.opcode(),
                    Opcode::Call
                        | Opcode::Call1
                        | Opcode::Call2
                        | Opcode::Call3
                        | Opcode::Call4
                        | polyasm_format::operator_rows!()
                )
                .then_some(pc);
            }
            pc = pc.checked_add(u32::from(instruction.advance()))?;
        }
        None
    }

    /// Answers the canonical wire offset one interchange relocation writes at.
    ///
    /// This is the fixup's serialized byte address. The pc-relative place uses
    /// the executable's counter space instead, which `counter` translates from
    /// the source position across every expanded packet frame.
    pub(crate) fn wire_offset(
        &self,
        offset: u32,
        kind: RelocationKind,
    ) -> Option<u32> {
        // Cranelift anchors its host-call relocation at the instruction start,
        // before emitting its extended opcode and one-byte id. Every other
        // interchange relocation points at its operand bytes directly.
        let positions = if kind == RelocationKind::HostCall8 {
            &self.host_calls
        } else {
            &self.operands
        };
        let (record, operand) =
            (*positions.get(usize::try_from(offset).ok()?)?)?;
        self.stream.operand_wire_offset(OperandSite {
            instruction: record,
            operand,
        })
    }

    /// Answers whether the call that owned one relocation became the register
    /// row of the instruction it named, so the relocation names zero callees
    /// from then on.
    pub(crate) fn answers_library_call(&self, offset: u32) -> bool {
        self.library_calls.contains(&offset)
    }

    pub(crate) fn counter(&self, source: u32) -> Result<u32> {
        self.counters.translate(source)
    }

    pub(crate) fn into_stream(self) -> InstructionStream {
        self.stream
    }
}

/// Frames one Cranelift-emitted interchange buffer as PolyASM instructions.
pub(crate) fn frame(framing: Framing<'_>) -> Result<FramedCode> {
    let Framing {
        aliases,
        code,
        pointer_width,
        relocations,
    } = framing;
    let mut records = Vec::new();
    let mut expansions = Vec::new();
    let mut operands_at = vec![None; code.len()];
    let mut host_calls = vec![None; code.len()];
    let mut library_calls = BTreeSet::new();
    let mut cursor = 0;
    while cursor < code.len() {
        let byte = code[cursor];
        let (opcode, prefix, translated) = if byte == INTERCHANGE_ESCAPE {
            let payload = u16::from_le_bytes(
                <[u8; 2]>::try_from(
                    code.get(cursor + 1..cursor + 3).ok_or_else(invalid)?,
                )
                .map_err(|_| invalid())?,
            );
            let translated = vector(payload, &code[cursor + 3..]);
            let opcode = match &translated {
                Some((opcode, _, _)) => *opcode,
                None => {
                    interchange_escaped_opcode(payload).ok_or_else(invalid)?
                }
            };
            (opcode, 3, translated)
        } else {
            (interchange_opcode(byte).ok_or_else(invalid)?, 1, None)
        };
        let opcode = pointer_address(opcode, pointer_width);
        let tail = &code[cursor + prefix..];
        if opcode == Opcode::CallIndirectHost {
            let source_advance = prefix + 1;
            let relocation_offset =
                u32::try_from(cursor).map_err(|_| invalid())?;
            let runtime = relocations.iter().find_map(|relocation| {
                if relocation.offset != relocation_offset
                    || relocation.kind != RelocationKind::HostCall8
                    || relocation.addend != 0
                {
                    return None;
                }
                let RelocationTarget::Function(name) = &relocation.target
                else {
                    return None;
                };
                runtime::operation(aliases.get(name)?)
            });
            if let Some(opcode) = runtime {
                let source_advance_counters =
                    u16::try_from(source_advance).map_err(|_| invalid())?;
                let record = runtime::frame(opcode, source_advance_counters);
                let bytes = runtime::grown(&record, source_advance_counters);
                if bytes != 0 {
                    expansions.push(counter::Expansion {
                        record: records.len(),
                        source_end: u32::try_from(cursor + source_advance)
                            .map_err(|_| invalid())?,
                        bytes,
                    });
                }
                records.push(record);
                cursor += source_advance;
                continue;
            }
            let relocation = relocations.iter().find(|relocation| {
                relocation.offset == relocation_offset
                    && relocation.kind == RelocationKind::HostCall8
                    && matches!(
                        &relocation.target,
                        RelocationTarget::MemoryCompare
                            | RelocationTarget::MemoryCopy
                            | RelocationTarget::MemoryMove
                            | RelocationTarget::MemorySet
                    )
            });
            if let Some(relocation) = relocation {
                let advance =
                    u16::try_from(source_advance).map_err(|_| invalid())?;
                match &relocation.target {
                    RelocationTarget::MemoryCompare => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryCompare,
                            operand_offset: advance
                                .checked_sub(4)
                                .ok_or_else(invalid)?,
                            operands: vec![0, 0, 1, 2],
                        });
                    }
                    RelocationTarget::MemoryCopy => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryCopy,
                            operand_offset: advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: vec![0, 1, 2],
                        });
                    }
                    RelocationTarget::MemoryMove => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryMove,
                            operand_offset: advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: vec![0, 1, 2],
                        });
                    }
                    RelocationTarget::MemorySet => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemorySet,
                            operand_offset: advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: vec![0, 1, 2],
                        });
                    }
                    _ => return Err(invalid()),
                }
                cursor += source_advance;
                continue;
            }
        }
        let argument_count = match opcode {
            Opcode::Call => Some(0),
            Opcode::Call1 => Some(1),
            Opcode::Call2 => Some(2),
            Opcode::Call3 => Some(3),
            _ => None,
        };
        if let Some(argument_count) = argument_count {
            let source_advance = prefix + argument_count + 4;
            let relocation_offset = cursor
                .checked_add(prefix + argument_count)
                .and_then(|offset| u32::try_from(offset).ok())
                .ok_or_else(invalid)?;
            if let Some(relocation) = relocations.iter().find(|relocation| {
                relocation.offset == relocation_offset
                    && relocation.kind == RelocationKind::PcRelative32
            }) {
                let arguments = tail
                    .get(..argument_count)
                    .ok_or_else(invalid)?
                    .iter()
                    .map(|number| Register::named(*number).ok_or_else(invalid))
                    .collect::<Result<Vec<_>>>()?;
                // A call of an operator instruction is its row over the
                // descriptor register, and the call's own relocation stays as
                // the row's record: the link closes it on the instruction's
                // portable body, which a machine with zero engines for the
                // operator enters. A call that names zero arguments holds the
                // descriptor in `x0` already, which the row names.
                if let RelocationTarget::Function(name) = &relocation.target
                    && let Some((row, Some(_))) =
                        polyasm_format::library::instruction(name)
                    && polyasm_format::operator::is_operator(row)
                    && argument_count <= 1
                {
                    let advance =
                        u16::try_from(source_advance).map_err(|_| invalid())?;
                    let shift = 1 - argument_count;
                    let mut operands = vec![0_u8; shift];
                    operands.extend_from_slice(
                        tail.get(..argument_count + 4).ok_or_else(invalid)?,
                    );
                    let operand_offset = advance
                        .checked_sub(
                            u16::try_from(operands.len())
                                .map_err(|_| invalid())?,
                        )
                        .ok_or_else(invalid)?;
                    let index = records.len();
                    for source in 0..argument_count + 4 {
                        operands_at[cursor + prefix + source] =
                            Some((index, source + shift));
                    }
                    records.push(InstructionRecord {
                        advance,
                        opcode: row,
                        operand_offset,
                        operands,
                    });
                    cursor += source_advance;
                    continue;
                }
                if let RelocationTarget::Function(name) = &relocation.target
                    && let Some(record) = library_row(
                        polyasm_format::library::instruction(name).and_then(
                            |(row, record)| record.is_none().then_some(row),
                        ),
                        u16::try_from(source_advance).map_err(|_| invalid())?,
                        &arguments,
                    )
                {
                    library_calls.insert(relocation.offset);
                    records.push(record);
                    cursor += source_advance;
                    continue;
                }
                if let Some(record) = packet::frame(packet::Framing {
                    advance: u16::try_from(source_advance)
                        .map_err(|_| invalid())?,
                    arguments: &arguments,
                    target: &relocation.target,
                })? {
                    if pointer_width != PointerWidth::Bits64
                        || relocation.addend != 0
                    {
                        return Err(invalid());
                    }
                    expansions.push(counter::Expansion {
                        record: records.len(),
                        source_end: u32::try_from(cursor + source_advance)
                            .map_err(|_| invalid())?,
                        bytes: record
                            .advance
                            .checked_sub(
                                u16::try_from(source_advance)
                                    .map_err(|_| invalid())?,
                            )
                            .ok_or_else(invalid)?,
                    });
                    records.push(record);
                    cursor += source_advance;
                    continue;
                }
            }
            let relocation = relocations.iter().find(|relocation| {
                relocation.offset == relocation_offset
                    && relocation.kind == RelocationKind::PcRelative32
                    && matches!(
                        &relocation.target,
                        RelocationTarget::MemoryCompare
                            | RelocationTarget::MemoryCopy
                            | RelocationTarget::MemoryCopy8
                            | RelocationTarget::MemoryCopy64
                            | RelocationTarget::MemoryMove
                            | RelocationTarget::MemorySet
                    )
            });
            if let Some(relocation) = relocation {
                let supplied =
                    tail.get(..argument_count).ok_or_else(invalid)?;
                let mut arguments = [0_u8, 1, 2];
                arguments[..argument_count].copy_from_slice(supplied);
                let advance =
                    u16::try_from(source_advance).map_err(|_| invalid())?;
                match &relocation.target {
                    RelocationTarget::MemoryCompare => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryCompare,
                            operand_offset: advance
                                .checked_sub(4)
                                .ok_or_else(invalid)?,
                            operands: vec![
                                0,
                                arguments[0],
                                arguments[1],
                                arguments[2],
                            ],
                        });
                    }
                    RelocationTarget::MemoryCopy => {
                        let memory_advance = if arguments[0] == 0 {
                            advance
                        } else {
                            advance.checked_sub(2).ok_or_else(invalid)?
                        };
                        records.push(InstructionRecord {
                            advance: memory_advance,
                            opcode: Opcode::MemoryCopy,
                            operand_offset: memory_advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: arguments.to_vec(),
                        });
                        if arguments[0] != 0 {
                            records.push(InstructionRecord {
                                advance: 2,
                                opcode: Opcode::Xmov,
                                operand_offset: 0,
                                operands: vec![0, arguments[0]],
                            });
                        }
                    }
                    RelocationTarget::MemoryCopy8 => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryCopy8,
                            operand_offset: advance
                                .checked_sub(2)
                                .ok_or_else(invalid)?,
                            operands: vec![arguments[0], arguments[1]],
                        });
                    }
                    RelocationTarget::MemoryCopy64 => {
                        records.push(InstructionRecord {
                            advance,
                            opcode: Opcode::MemoryCopy64,
                            operand_offset: advance
                                .checked_sub(2)
                                .ok_or_else(invalid)?,
                            operands: vec![arguments[0], arguments[1]],
                        });
                    }
                    RelocationTarget::MemoryMove => {
                        let memory_advance = if arguments[0] == 0 {
                            advance
                        } else {
                            advance.checked_sub(2).ok_or_else(invalid)?
                        };
                        records.push(InstructionRecord {
                            advance: memory_advance,
                            opcode: Opcode::MemoryMove,
                            operand_offset: memory_advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: arguments.to_vec(),
                        });
                        if arguments[0] != 0 {
                            records.push(InstructionRecord {
                                advance: 2,
                                opcode: Opcode::Xmov,
                                operand_offset: 0,
                                operands: vec![0, arguments[0]],
                            });
                        }
                    }
                    RelocationTarget::MemorySet => {
                        let memory_advance = if arguments[0] == 0 {
                            advance
                        } else {
                            advance.checked_sub(2).ok_or_else(invalid)?
                        };
                        records.push(InstructionRecord {
                            advance: memory_advance,
                            opcode: Opcode::MemorySet,
                            operand_offset: memory_advance
                                .checked_sub(3)
                                .ok_or_else(invalid)?,
                            operands: arguments.to_vec(),
                        });
                        if arguments[0] != 0 {
                            records.push(InstructionRecord {
                                advance: 2,
                                opcode: Opcode::Xmov,
                                operand_offset: 0,
                                operands: vec![0, arguments[0]],
                            });
                        }
                    }
                    _ => return Err(invalid()),
                }
                cursor += source_advance;
                continue;
            }
        }
        if let Some((translated, operands, consumed)) = translated {
            // The frame keeps the source instruction's length so that every
            // later instruction still starts where the input ISA's
            // pc-relative targets say it does; only the operand bytes are
            // restated in PolyASM's own order.
            let advance =
                u16::try_from(prefix + consumed).map_err(|_| invalid())?;
            if pointer_width == PointerWidth::Bits64
                && let Some(split) = halves(translated, &operands)?
            {
                // The halves keep the source counters at their head and
                // grow by what the source frame leaves short, so a landing
                // past the access moves by exactly that growth.
                let source_end = u32::try_from(cursor + prefix + consumed)
                    .map_err(|_| invalid())?;
                let mut remaining = advance;
                for record in split {
                    let source = record.advance.min(remaining);
                    remaining -= source;
                    let bytes = record.advance - source;
                    if bytes != 0 {
                        expansions.push(counter::Expansion {
                            record: records.len(),
                            source_end,
                            bytes,
                        });
                    }
                    records.push(record);
                }
                if remaining != 0 {
                    return Err(invalid());
                }
                cursor += prefix + consumed;
                continue;
            }
            let offset = u16::try_from(operands.len())
                .ok()
                .and_then(|len| advance.checked_sub(len))
                .ok_or_else(invalid)?;
            let record = InstructionRecord {
                advance,
                opcode: translated,
                operand_offset: offset,
                operands,
            };
            records.push(record);
            cursor += prefix + consumed;
            continue;
        }
        let (mut record, source_operands) = (0..=tail.len())
            .find_map(|len| {
                let advance = u16::try_from(prefix + len).ok()?;
                let record = InstructionRecord {
                    advance,
                    opcode,
                    operand_offset: u16::try_from(prefix).ok()?,
                    operands: tail[..len].to_vec(),
                };
                InstructionStream::try_encoded(core::slice::from_ref(&record))
                    .ok()
                    .map(|_| (record, len))
            })
            .ok_or_else(invalid)?;
        if record.opcode == Opcode::Xmov
            && record.operands.get(1).copied() == Some(STACK_POINTER.number())
        {
            record.opcode = Opcode::XmovFp;
            record.operands.truncate(1);
            record.operand_offset = record
                .advance
                .checked_sub(
                    u16::try_from(record.operands.len())
                        .map_err(|_| invalid())?,
                )
                .ok_or_else(invalid)?;
            InstructionStream::try_encoded(core::slice::from_ref(&record))?;
        }
        let index = records.len();
        if opcode == Opcode::CallIndirectHost {
            host_calls[cursor] = Some((index, 0));
        }
        for operand in 0..record.operands.len() {
            operands_at[cursor + prefix + operand] = Some((index, operand));
        }
        records.push(record);
        cursor += prefix + source_operands;
    }
    let mapping = counter::Map { expansions };
    mapping.rewrite(counter::Rewrite {
        records: &mut records,
        relocations,
    })?;
    let counters = counters(&records)?;
    let mapped_relocations = mapping.relocations(relocations)?;
    let landings = landings(Walked {
        counters: &counters,
        records: &records,
        relocations: &mapped_relocations,
    });
    let taken = (0..records.len())
        .map(|index| {
            settled(Settled {
                counters: &counters,
                index,
                landings: &landings,
                records: &records,
            })
        })
        .collect::<Vec<_>>();
    let mut kept: Vec<InstructionRecord> = Vec::with_capacity(records.len());
    let mut seats: Vec<Option<usize>> = vec![None; records.len()];
    for (index, record) in records.into_iter().enumerate() {
        let donor = match taken.get(index) {
            Some(true) => kept.last_mut(),
            _ => None,
        };
        if let Some(donor) = donor
            && let Some(advance) = donor.advance.checked_add(record.advance)
            && let Some(offset) =
                donor.operand_offset.checked_add(record.advance)
        {
            donor.advance = advance;
            donor.operand_offset = offset;
            continue;
        }
        seats[index] = Some(kept.len());
        kept.push(record);
    }
    for site in operands_at.iter_mut().chain(host_calls.iter_mut()) {
        let reseated = site.and_then(|held| {
            let seat = seats.get(held.0).copied().flatten()?;
            Some((seat, held.1))
        });
        *site = reseated;
    }
    let stream = InstructionStream::try_encoded(&kept)?;
    if stream.code_size()
        != mapping
            .translate(u32::try_from(code.len()).map_err(|_| invalid())?)?
    {
        return Err(invalid());
    }
    Ok(FramedCode {
        operands: operands_at,
        host_calls,
        stream,
        counters: mapping,
        library_calls,
    })
}

/// Restates Pulley's plain host address at the PolyASM target's pointer width.
///
/// Pulley calls this operand `AddrO32` because its displacement is an `i32`,
/// but its interpreter and lowering both read the base as a host pointer.  In
/// PolyASM, `O32` and `O64` instead name the width of that base address.  The
/// target triple is therefore the missing fact at this interchange boundary.
/// The little-endian integer and float forms with an O64 twin use that
/// twin on `polyasm64`; `polyasm32` keeps the original O32 row.  The
/// null-checked `Z` forms carry the same operands over the same 32-bit base,
/// and a Rust body reaches them through a trapping memory flag on a plain host
/// pointer, so on `polyasm64` they take the same O64 twin.  Guarded
/// WebAssembly offsets remain G32 and are deliberately outside this
/// translation.
fn pointer_address(opcode: Opcode, pointer_width: PointerWidth) -> Opcode {
    match (pointer_width, opcode) {
        (PointerWidth::Bits64, Opcode::XLoad8U32O32) => Opcode::XLoad8U32O64,
        (PointerWidth::Bits64, Opcode::XLoad8S32O32) => Opcode::XLoad8S32O64,
        (PointerWidth::Bits64, Opcode::XLoad16LeU32O32) => {
            Opcode::XLoad16LeU32O64
        }
        (PointerWidth::Bits64, Opcode::XLoad16LeS32O32) => {
            Opcode::XLoad16LeS32O64
        }
        (PointerWidth::Bits64, Opcode::XLoad32LeO32) => Opcode::XLoad32LeO64,
        (PointerWidth::Bits64, Opcode::XLoad64LeO32) => Opcode::XLoad64LeO64,
        (PointerWidth::Bits64, Opcode::XStore8O32) => Opcode::XStore8O64,
        (PointerWidth::Bits64, Opcode::XStore16LeO32) => Opcode::XStore16LeO64,
        (PointerWidth::Bits64, Opcode::XStore32LeO32) => Opcode::XStore32LeO64,
        (PointerWidth::Bits64, Opcode::XStore64LeO32) => Opcode::XStore64LeO64,
        (PointerWidth::Bits64, Opcode::Fload32LeO32) => Opcode::Fload32LeO64,
        (PointerWidth::Bits64, Opcode::Fload64LeO32) => Opcode::Fload64LeO64,
        (PointerWidth::Bits64, Opcode::Fstore32LeO32) => Opcode::Fstore32LeO64,
        (PointerWidth::Bits64, Opcode::Fstore64LeO32) => Opcode::Fstore64LeO64,
        (PointerWidth::Bits64, Opcode::XLoad8U32Z) => Opcode::XLoad8U32O64,
        (PointerWidth::Bits64, Opcode::XLoad8S32Z) => Opcode::XLoad8S32O64,
        (PointerWidth::Bits64, Opcode::XLoad16LeU32Z) => {
            Opcode::XLoad16LeU32O64
        }
        (PointerWidth::Bits64, Opcode::XLoad16LeS32Z) => {
            Opcode::XLoad16LeS32O64
        }
        (PointerWidth::Bits64, Opcode::XLoad32LeZ) => Opcode::XLoad32LeO64,
        (PointerWidth::Bits64, Opcode::XLoad64LeZ) => Opcode::XLoad64LeO64,
        (PointerWidth::Bits64, Opcode::XStore8Z) => Opcode::XStore8O64,
        (PointerWidth::Bits64, Opcode::XStore16LeZ) => Opcode::XStore16LeO64,
        (PointerWidth::Bits64, Opcode::XStore32LeZ) => Opcode::XStore32LeO64,
        (PointerWidth::Bits64, Opcode::XStore64LeZ) => Opcode::XStore64LeO64,
        (PointerWidth::Bits64, Opcode::Fload32LeZ) => Opcode::Fload32LeO64,
        (PointerWidth::Bits64, Opcode::Fload64LeZ) => Opcode::Fload64LeO64,
        (PointerWidth::Bits64, Opcode::Fstore32LeZ) => Opcode::Fstore32LeO64,
        (PointerWidth::Bits64, Opcode::Fstore64LeZ) => Opcode::Fstore64LeO64,
        (_, opcode) => opcode,
    }
}

/// Restates one call of a register instruction as the registry row it is.
///
/// The interchange convention passes the row's floating operands in `f0` and
/// `f1` and an integer operand in `x0`, which a call of one argument names
/// as the register it moves there, and answers in `f0` or `x0`. So the row
/// reads exactly the registers the callee reads and writes the one it
/// answers in, spelled through `polytime-machine-polyasm`'s [`RegisterRow`],
/// and the frame keeps the call's length. A call that moves an integer
/// argument the row leaves unread stays a call.
fn library_row(
    row: Option<Opcode>,
    advance: u16,
    arguments: &[Register],
) -> Option<InstructionRecord> {
    let row = row?;
    let mut registers = Vec::new();
    let mut floats = 0_u8;
    let mut integers = 0_usize;
    for (index, bank) in row.banks().slots().iter().enumerate() {
        let Some(bank) = bank else { break };
        let register = match (index, bank) {
            (0, _) => Register::R0,
            (_, polyasm_format::bank::Bank::Float) => {
                floats += 1;
                Register::named(floats - 1)?
            }
            (_, polyasm_format::bank::Bank::Integer) => {
                integers += 1;
                match arguments.get(integers - 1) {
                    Some(moved) => *moved,
                    None => Register::named(u8::try_from(integers - 1).ok()?)?,
                }
            }
            _ => return None,
        };
        registers.push(register);
    }
    if arguments.len() > integers {
        return None;
    }
    let mut spelled = [0_u8; SCRATCH];
    let length = RegisterRow {
        opcode: row,
        registers: &registers,
    }
    .write(&mut spelled)
    .ok()?;
    let operands = spelled.get(..length)?.to_vec();
    let operand_offset =
        advance.checked_sub(u16::try_from(operands.len()).ok()?)?;
    let record = InstructionRecord {
        advance,
        opcode: row,
        operand_offset,
        operands,
    };
    InstructionStream::try_encoded(core::slice::from_ref(&record)).ok()?;
    Some(record)
}

/// One framed body beside the relocations stated against the buffer it came
/// from.
struct Walked<'a> {
    counters: &'a [u32],
    records: &'a [InstructionRecord],
    relocations: &'a [Relocation],
}

/// One settled-seating question asked of one row of a framed body.
struct Settled<'a> {
    counters: &'a [u32],
    index: usize,
    landings: &'a BTreeSet<u32>,
    records: &'a [InstructionRecord],
}

/// Answers the program counter each framed record sits at.
///
/// These are executable counters after packet-frame expansion. Landings are
/// translated into this same space before the settled-row pass reads them.
fn counters(records: &[InstructionRecord]) -> Result<Vec<u32>> {
    let mut counters = Vec::with_capacity(records.len());
    let mut counter = 0_u32;
    for record in records {
        counters.push(counter);
        counter = counter
            .checked_add(u32::from(record.advance))
            .ok_or_else(invalid)?;
    }
    Ok(counters)
}

/// Answers every counter this body arrives at other than by falling through.
///
/// Read off the wire schema rather than off a list of opcodes: a trailing
/// displacement is a landing, every arm of a jump table is a landing measured
/// from the arm's own byte, and a relocation naming an offset in this same
/// body is a landing the linker writes. The answer is deliberately wide -- a
/// call's placeholder displacement answers here as well, and a row named as a
/// landing is always kept -- because a row wrongly left out of this set is a
/// row taken out from under a branch.
fn landings(walked: Walked<'_>) -> BTreeSet<u32> {
    let mut sites = BTreeSet::new();
    for relocation in walked.relocations {
        if let RelocationTarget::SelfFunctionOffset(offset) = relocation.target
        {
            sites.insert(offset);
        }
    }
    for (record, counter) in walked.records.iter().zip(walked.counters) {
        let mut position = 0_usize;
        let mut arms = 0_usize;
        for field in wire::fields(record.opcode.operand_layout()) {
            let bytes = field.extent.width().bytes();
            let repeats = match field.extent {
                WireExtent::Once(_) => 1,
                WireExtent::Counted(_) => arms,
            };
            for _ in 0..repeats {
                let held = position
                    .checked_add(bytes)
                    .and_then(|end| record.operands.get(position..end));
                match field.operand {
                    WireOperand::ArmCount => {
                        arms = held
                            .and_then(|held| <[u8; 4]>::try_from(held).ok())
                            .map(u32::from_le_bytes)
                            .and_then(|count| usize::try_from(count).ok())
                            .unwrap_or_default();
                    }
                    WireOperand::Address
                    | WireOperand::Record
                    | WireOperand::Target => {
                        if let Some(site) = landing(Displaced {
                            held,
                            origin: i64::from(*counter),
                        }) {
                            sites.insert(site);
                        }
                    }
                    WireOperand::Arm => {
                        let origin = u32::try_from(position)
                            .ok()
                            .and_then(|position| position.checked_add(*counter))
                            .and_then(|origin| {
                                origin.checked_add(u32::from(
                                    record.operand_offset,
                                ))
                            });
                        if let Some(site) = origin.and_then(|origin| {
                            landing(Displaced {
                                held,
                                origin: i64::from(origin),
                            })
                        }) {
                            sites.insert(site);
                        }
                    }
                    WireOperand::FrameSaveWord
                    | WireOperand::GuardedAddressWord
                    | WireOperand::PackedRegisterWord
                    | WireOperand::PackedShiftWord
                    | WireOperand::Register(_)
                    | WireOperand::Signed
                    | WireOperand::SpillSlot
                    | WireOperand::SyscallId
                    | WireOperand::TargetIndex
                    | WireOperand::TargetOffset
                    | WireOperand::Unsigned
                    | WireOperand::Wide => {}
                }
                position = position.saturating_add(bytes);
            }
        }
    }
    sites
}

/// One displacement beside the counter it is measured from.
struct Displaced<'a> {
    held: Option<&'a [u8]>,
    origin: i64,
}

/// Answers the counter one four-byte displacement names, and an empty answer
/// where the sum leaves this body's counter space.
fn landing(displaced: Displaced<'_>) -> Option<u32> {
    let held = <[u8; 4]>::try_from(displaced.held?).ok()?;
    let landing = displaced
        .origin
        .checked_add(i64::from(i32::from_le_bytes(held)))?;
    u32::try_from(landing).ok()
}

/// Answers the register one row writes its answer into, and an empty answer for
/// a row whose schema opens with another slot.
fn destination(record: &InstructionRecord) -> Option<Register> {
    if !matches!(written::written(record.opcode), Written::One(_)) {
        return None;
    }
    let field = wire::fields(record.opcode.operand_layout()).first()?;
    match field.operand {
        WireOperand::Register(SchemaSlot::First) => {
            record.operands.first().copied().and_then(Register::named)
        }
        WireOperand::PackedRegisterWord | WireOperand::PackedShiftWord => {
            let held = record.operands.first_chunk::<2>()?;
            u8::try_from(u16::from_le_bytes(*held) & PACKED_REGISTER_MASK)
                .ok()
                .and_then(Register::named)
        }
        _ => None,
    }
}

/// Answers whether the row at `index` is a `Zext32` that leaves every bit as
/// it is.
///
/// Three facts hold together. The row widens a register into itself, so it
/// leaves every bit in place; the row in front of it writes that same register
/// and [`width::zero_filled`] says that write already left zeroes above bit
/// thirty-one, so the value is already wide; and every branch lands elsewhere,
/// so the one way to reach it is through the write in front. The last is why
/// this asks [`landings`] beside the two opcodes: a row reached from a branch
/// carries whatever the branch's own road left in the register.
///
/// # What this costs the host machine
///
/// The host machine seats the carrier of such a value in a host register of
/// its own, so the row is only a row. Against the resident bank, on 11,040
/// removals out of one image, `malloc-0-zeroed-1000-x` gains 5.0%,
/// `malloc-64-uninit-1000-x` gains 3.1% to 5.9%, `malloc-0-uninit-1000-x`
/// stands within half a percent, and `copy-4-kib-1000-x` stays within 0.07%;
/// per iteration both malloc-0 names retire fewer instructions with the rows
/// gone.
fn settled(asked: Settled<'_>) -> bool {
    let Some(record) = asked.records.get(asked.index) else {
        return false;
    };
    if record.opcode != Opcode::Zext32 {
        return false;
    }
    let Some([destination_byte, source]) = record.operands.first_chunk::<2>()
    else {
        return false;
    };
    if destination_byte != source {
        return false;
    }
    let Some(counter) = asked.counters.get(asked.index) else {
        return false;
    };
    if asked.landings.contains(counter) {
        return false;
    }
    let Some(earlier) = asked
        .index
        .checked_sub(1)
        .and_then(|index| asked.records.get(index))
    else {
        return false;
    };
    if transfer::onward(earlier.opcode) != Onward::Continues {
        return false;
    }
    if !width::zero_filled(earlier.opcode) {
        return false;
    }
    destination(earlier).is_some_and(|register| {
        Some(register) == Register::named(*destination_byte)
    })
}

/// Names the PolyASM byte-vector instruction one input-ISA instruction is.
///
/// Answers the translated opcode, its operands in PolyASM's order, and how
/// many source operand bytes the instruction spent. The two ISAs already agree
/// on the operand order of a splat, a bitmask and a vector access, so those
/// bytes are the translation. A three-register operation arrives packed into
/// one dense sixteen-bit field and is restated as three bytes. PolyASM owns
/// zero vector moves, so a move is the disjunction of a register with itself,
/// which is the same value in one instruction rather than a second opcode the
/// public ISA would then have to keep forever.
fn vector(payload: u16, operands: &[u8]) -> Option<(Opcode, Vec<u8>, usize)> {
    match payload {
        VSPLATX8 => {
            Some((Opcode::VectorSplat8X128, operands.get(..2)?.to_vec(), 2))
        }
        VBITMASK8X16 => {
            Some((Opcode::VectorBitmask8X128, operands.get(..2)?.to_vec(), 2))
        }
        VLOAD128_O32 | VLOAD128_Z => {
            Some((Opcode::VectorLoadX128, operands.get(..6)?.to_vec(), 6))
        }
        VSTORE128_LE_O32 | VSTORE128_LE_Z => {
            Some((Opcode::VectorStoreX128, operands.get(..6)?.to_vec(), 6))
        }
        VSHUFFLE => {
            Some((Opcode::VectorShuffle8X128, operands.get(..19)?.to_vec(), 19))
        }
        VMOV => {
            let registers = operands.get(..2)?;
            Some((
                Opcode::VectorOrX128,
                vec![registers[0], registers[1], registers[1]],
                2,
            ))
        }
        VEQ8X16 | VBAND128 | VBOR128 | VSWIZZLEI8X16 | VSHLI8X16
        | VSHRI8X16_U | VSHRI8X16_S => {
            let translated = match payload {
                VEQ8X16 => Opcode::VectorCompareEq8X128,
                VBAND128 => Opcode::VectorAndX128,
                VSWIZZLEI8X16 => Opcode::VectorSwizzle8X128,
                VSHLI8X16 => Opcode::VectorShiftLeft8X128,
                VSHRI8X16_U => Opcode::VectorShiftRightUnsigned8X128,
                VSHRI8X16_S => Opcode::VectorShiftRightSigned8X128,
                _ => Opcode::VectorOrX128,
            };
            let packed = u16::from_le_bytes(
                <[u8; 2]>::try_from(operands.get(..2)?).ok()?,
            );
            let registers = vec![
                u8::try_from(packed & 0b1_1111).ok()?,
                u8::try_from((packed >> 5) & 0b1_1111).ok()?,
                u8::try_from((packed >> 10) & 0b1_1111).ok()?,
            ];
            Some((translated, registers, 2))
        }
        _ => None,
    }
}

/// Restates one 128-bit vector access as its two eight-byte halves.
///
/// A PolyASM vector access names a 32-bit base, and a `polyasm64` guest
/// holds its stack and its upper heap past four gibibytes, so each half
/// crosses memory through the integer row with an O64 base and lands in or
/// leaves its lane through the lane rows, carried by
/// [`LANE_REGISTER`]. A load reads the lower half into the low lane and the
/// upper half into the high lane; a store writes them back in the same order.
/// Every record's frame is exactly its operands, and the caller spreads the
/// source frame over them. Any other row answers `None`.
fn halves(
    opcode: Opcode,
    operands: &[u8],
) -> Result<Option<Vec<InstructionRecord>>> {
    let (vector, base, displacement) = match (opcode, operands) {
        (Opcode::VectorLoadX128, [vector, base, displacement @ ..])
        | (Opcode::VectorStoreX128, [base, displacement @ .., vector]) => (
            *vector,
            *base,
            i32::from_le_bytes(
                <[u8; 4]>::try_from(displacement).map_err(|_| invalid())?,
            ),
        ),
        _ => return Ok(None),
    };
    let mut split = Vec::with_capacity(4);
    for (lane, offset) in [(LOW_LANE, 0), (HIGH_LANE, HALF_BYTES)] {
        let at = displacement
            .checked_add(offset)
            .ok_or_else(invalid)?
            .to_le_bytes();
        if opcode == Opcode::VectorLoadX128 {
            let mut loaded = vec![LANE_REGISTER, base];
            loaded.extend_from_slice(&at);
            split.push(framed(Opcode::XLoad64LeO64, loaded)?);
            split.push(framed(
                Opcode::VInsertX64,
                vec![vector, vector, LANE_REGISTER, lane],
            )?);
        } else {
            split.push(framed(
                Opcode::XExtractV64x2,
                vec![LANE_REGISTER, vector, lane],
            )?);
            let mut stored = vec![base];
            stored.extend_from_slice(&at);
            stored.push(LANE_REGISTER);
            split.push(framed(Opcode::XStore64LeO64, stored)?);
        }
    }
    Ok(Some(split))
}

/// Answers the record whose frame is exactly its operands.
fn framed(opcode: Opcode, operands: Vec<u8>) -> Result<InstructionRecord> {
    Ok(InstructionRecord {
        advance: u16::try_from(operands.len()).map_err(|_| invalid())?,
        opcode,
        operand_offset: 0,
        operands,
    })
}

fn invalid() -> polyasm_format::Error {
    polyasm_format::Error::module(polyasm_format::ErrorKind::InvalidSection)
}
