//! Moving one loop of a record into a record of its own.
//!
//! The loop's frames are copied unchanged into a new record whose one
//! parameter is a words array: word zero answers which way the loop left,
//! and one word per register (two for a vector) carries every register in
//! and out. The record it came from keeps its other frames byte for byte;
//! its loop header becomes a jump to a stub that writes every register into
//! the words array below its stack pointer, calls the new record, reads every
//! register back and continues at the target the loop left for. Every
//! register crossing both ways is what keeps the rewritten image's answers
//! the CPU body's: a register the loop leaves alone comes back as it went.
//!
//! The new record runs with the stack pointer of the record it came from, so
//! the loop's own stack slots are where they were; the words array lies below
//! that stack pointer, read before the loop runs and written after it ends.

use std::collections::{BTreeMap, BTreeSet};

use polyasm_format::{
    SectionKind,
    bank::{FloatFile, IntegerFile, VectorFile},
    executable::{
        self, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, Opcode, OperandLayout, Relocation,
    },
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter as _;

use crate::lift::{
    ir::{REGISTERS, STACK},
    loops::{End, Shape},
};

/// What one outlining made.
#[derive(Clone, Debug)]
pub struct Outlined {
    /// The rewritten container.
    pub bytes: Vec<u8>,
    /// The record the loop now is.
    pub record: u32,
    /// Bytes of the words array.
    pub words: u32,
    /// The record-local step each exit continues at, by exit ordinal.
    pub exits: Vec<u32>,
}

/// One frame as the stream spells it.
fn record_of(frame: &executable::Instruction<'_>) -> InstructionRecord {
    InstructionRecord {
        advance: frame.advance(),
        opcode: frame.opcode(),
        operand_offset: frame.operand_offset(),
        operands: frame.operands().to_vec(),
    }
}

/// Where one transferring frame keeps its displacements: operand byte, and
/// how far past the frame start each is measured from.
fn displacements(record: &InstructionRecord) -> Vec<(usize, u32)> {
    match record.opcode.operand_layout() {
        OperandLayout::Target
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target => {
            let at = record.operands.len().saturating_sub(4);
            vec![(at, 0)]
        }
        OperandLayout::JumpTable => {
            let count = record.operands.get(1..5).map_or(0, |bytes| {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                    as usize
            });
            (0..count)
                .map(|arm| {
                    let at = 5 + 4 * arm;
                    (at, u32::from(record.operand_offset) + at as u32)
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

fn read_i32(bytes: &[u8], at: usize) -> i32 {
    bytes.get(at..at + 4).map_or(0, |held| {
        i32::from_le_bytes([held[0], held[1], held[2], held[3]])
    })
}

fn write_i32(bytes: &mut [u8], at: usize, value: i32) {
    if let Some(slot) = bytes.get_mut(at..at + 4) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn integer(number: u8) -> Result<Banked<IntegerFile>, String> {
    Ok(Banked {
        register: Register::named(number).ok_or("register")?,
        file: IntegerFile,
    })
}

/// The frames a body of synthesized rows encodes to, with its relocations.
fn synthesized(
    rows: &[OpCode<'_>],
) -> Result<(Vec<InstructionRecord>, Vec<Relocation>), String> {
    let mut body = polytime_machine_polyasm::Body::new(
        polytime_machine_polyasm::OPERAND_OFFSET,
    );
    // Label zero stands at the first row: every synthesized transfer names
    // it and is rewritten once its frames are placed.
    let label = body.label();
    body.bind(label).map_err(|error| format!("{error}"))?;
    for row in rows {
        body.emit(row)
            .map_err(|error| format!("row {row:?}: {error}"))?;
    }
    let emitted = body.finish().map_err(|error| format!("{error}"))?;
    let records = executable::instructions(
        emitted.stream.bytes(),
        emitted.stream.code_size(),
    )
    .map_err(|error| format!("{error:?}"))?
    .map(|frame| record_of(&frame))
    .collect();
    Ok((records, emitted.relocations))
}

/// Every register crossing between the stub and the new record, with its
/// byte offset in the words array, and the array's size.
struct Words {
    slots: Vec<(Register, u8, u32)>,
    bytes: u32,
}

/// 0: integer, 1: float, 2: vector.
fn words(vectors: &BTreeSet<u8>) -> Result<Words, String> {
    let mut slots = Vec::new();
    let mut offset = 8_u32;
    for number in 0..REGISTERS as u8 {
        if number == STACK {
            continue;
        }
        slots.push((Register::named(number).ok_or("register")?, 0, offset));
        offset += 8;
    }
    for number in 0..REGISTERS as u8 {
        slots.push((Register::named(number).ok_or("register")?, 1, offset));
        offset += 8;
    }
    offset = offset.next_multiple_of(16);
    for &number in vectors {
        slots.push((Register::named(number).ok_or("register")?, 2, offset));
        offset += 16;
    }
    Ok(Words {
        slots,
        bytes: offset.next_multiple_of(16),
    })
}

/// Stores (or loads) every register of the words array at `base +
/// displacement`, `skip` left out.
fn moves<'a>(
    words: &Words,
    base: Banked<IntegerFile>,
    displacement: i32,
    load: bool,
    skip: Option<Register>,
    wide: bool,
    crossing: u128,
) -> Vec<OpCode<'a>> {
    let mut rows = Vec::new();
    for &(register, bank, offset) in &words.slots {
        if Some(register) == skip && bank == 0 {
            continue;
        }
        let position =
            usize::from(bank) * REGISTERS + usize::from(register.number());
        if crossing >> position & 1 == 0 {
            continue;
        }
        let displacement = displacement + offset as i32;
        rows.push(match (bank, load, wide) {
            (0, true, false) => OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                value: Banked {
                    register,
                    file: IntegerFile,
                },
                base,
                displacement,
            }),
            (0, false, false) => {
                OpCode::XStore64LeO32(operands::XStore64LeO32 {
                    value: Banked {
                        register,
                        file: IntegerFile,
                    },
                    base,
                    displacement,
                })
            }
            (0, true, true) => OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: Banked {
                    register,
                    file: IntegerFile,
                },
                base,
                displacement,
            }),
            (0, false, true) => {
                OpCode::XStore64LeO64(operands::XStore64LeO64 {
                    value: Banked {
                        register,
                        file: IntegerFile,
                    },
                    base,
                    displacement,
                })
            }
            (1, true, false) => OpCode::Fload64LeO32(operands::Fload64LeO32 {
                value: Banked {
                    register,
                    file: FloatFile,
                },
                base,
                displacement,
            }),
            (1, false, false) => {
                OpCode::Fstore64LeO32(operands::Fstore64LeO32 {
                    value: Banked {
                        register,
                        file: FloatFile,
                    },
                    base,
                    displacement,
                })
            }
            (1, true, true) => OpCode::Fload64LeO64(operands::Fload64LeO64 {
                value: Banked {
                    register,
                    file: FloatFile,
                },
                base,
                displacement,
            }),
            (1, false, true) => {
                OpCode::Fstore64LeO64(operands::Fstore64LeO64 {
                    value: Banked {
                        register,
                        file: FloatFile,
                    },
                    base,
                    displacement,
                })
            }
            (_, true, _) => OpCode::VectorLoadX128(operands::VectorLoadX128 {
                value: Banked {
                    register,
                    file: VectorFile,
                },
                base,
                displacement,
            }),
            (_, false, _) => {
                OpCode::VectorStoreX128(operands::VectorStoreX128 {
                    value: Banked {
                        register,
                        file: VectorFile,
                    },
                    base,
                    displacement,
                })
            }
        });
    }
    rows
}

/// Moves the loop whose header block starts at record-local step `header`
/// of `record` into a record of its own.
pub fn outline(
    bytes: &[u8],
    record: u32,
    header: u32,
) -> Result<Outlined, String> {
    let mut module = polyasm::decode_structural(bytes)
        .map_err(|error| format!("container: {error:?}"))?;
    let position = module
        .sections
        .iter()
        .position(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .ok_or("no executable section")?;
    let image = executable::decode(&module.sections[position])
        .map_err(|error| format!("executable: {error:?}"))?;
    let runtime = crate::lift::image::open(bytes)?;
    let program = runtime.program();
    let decoded = program
        .function_by_record(record)
        .ok_or("record outside the program")?;
    let function = image
        .functions()
        .get(record as usize)
        .ok_or("function outside the program")?;
    if function.name()
        != ::polyasm_format::ir::Program::record_name(&runtime, record)
    {
        return Err("record and function disagree".into());
    }
    let wide = image.pointer_width()
        == Some(polyasm_format::syscall::PointerWidth::Bits64);
    let shape = Shape::read(program, decoded)
        .map_err(|why| format!("shape: {why:?}"))?;
    if shape.routed {
        return Err("the record is entered through a dispatch block".into());
    }
    let looped = shape
        .loops
        .iter()
        .find(|looped| shape.blocks[looped.header as usize].start == header)
        .ok_or("no loop has that header")?;
    let frames: Vec<executable::Instruction<'_>> =
        function.instructions().collect();
    if frames.len() != decoded.count as usize {
        return Err("frames and steps disagree".into());
    }
    let mut starts = Vec::with_capacity(frames.len() + 1);
    let mut pc = 0_u32;
    for frame in &frames {
        starts.push(pc);
        pc += u32::from(frame.advance());
    }
    starts.push(pc);
    let at_pc: BTreeMap<u32, usize> = starts
        .iter()
        .enumerate()
        .map(|(index, &start)| (start, index))
        .collect();
    // The loop's steps, in program order, and where it leaves for.
    let mut inside = vec![false; frames.len()];
    let mut vectors = BTreeSet::new();
    let mut exits: Vec<u32> = Vec::new();
    for &block in &looped.blocks {
        let held = &shape.blocks[block as usize];
        if held.ends == End::Return {
            return Err("the loop returns from the record".into());
        }
        for local in held.start..held.end {
            inside[local as usize] = true;
            let step = program.at(decoded.first + local).ok_or("step")?;
            if polyasm_format::frame::frame(step.opcode).is_some()
                || matches!(step.opcode, Opcode::XSpill64 | Opcode::XRestore64)
            {
                return Err(format!(
                    "the loop moves the frame at step {local}"
                ));
            }
            for (slot, file) in
                step.regs.iter().zip(step.opcode.banks().slots())
            {
                if let (
                    Some(register),
                    Some(polyasm_format::bank::Bank::Vector),
                ) = (slot, file)
                {
                    vectors.insert(register.number());
                }
            }
        }
        for &(target, _) in &held.successors {
            if !looped.blocks.contains(&target) {
                let start = shape.blocks[target as usize].start;
                if !exits.contains(&start) {
                    exits.push(start);
                }
            }
        }
    }
    // A way out that only ever reaches a trap is copied into the new record
    // with the loop: the run ends there either way.
    let mut dead = vec![false; shape.blocks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (index, block) in shape.blocks.iter().enumerate() {
            if dead[index] {
                continue;
            }
            let ends = block.ends == End::Trap
                || (!block.successors.is_empty()
                    && block
                        .successors
                        .iter()
                        .all(|&(target, _)| dead[target as usize]));
            if ends && block.ends != End::Return {
                dead[index] = true;
                changed = true;
            }
        }
    }
    let mut tails: Vec<u32> = Vec::new();
    let mut work: Vec<u32> = shape
        .blocks
        .iter()
        .enumerate()
        .filter(|(index, block)| dead[*index] && exits.contains(&block.start))
        .map(|(index, _)| index as u32)
        .collect();
    while let Some(block) = work.pop() {
        if tails.contains(&block) || looped.blocks.contains(&block) {
            continue;
        }
        tails.push(block);
        work.extend(
            shape.blocks[block as usize]
                .successors
                .iter()
                .map(|&(target, _)| target),
        );
    }
    for &block in &tails {
        let held = &shape.blocks[block as usize];
        for local in held.start..held.end {
            inside[local as usize] = true;
        }
        exits.retain(|&exit| exit != held.start);
    }
    let (regions, _) = crate::lift::ssa::lift_all(program);
    let parameters = crate::lift::raise::parameters(program, &regions);
    let live = liveness(program, record, &shape, &regions, &parameters);
    let block_at: BTreeMap<u32, usize> = shape
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let outward = exits.iter().fold(0_u128, |all, exit| {
        all | block_at.get(exit).map_or(u128::MAX, |&block| live[block])
    }) & !(1 << STACK);
    let inward = (live[looped.header as usize] | outward) & !(1 << STACK);
    for position in 2 * REGISTERS..3 * REGISTERS {
        if (inward | outward) >> position & 1 == 1 {
            vectors.insert((position - 2 * REGISTERS) as u8);
        }
    }
    let words = words(&vectors)?;
    let array = words.bytes as i32;
    let stack = integer(STACK)?;
    let first = integer(0)?;
    // The new record: the prologue, the loop's frames, one exit block per way
    // out.
    let new_record = image.functions().len() as u32;
    let (mut records, _) = synthesized(&moves(
        &words,
        first,
        0,
        true,
        Some(Register::named(0).ok_or("register")?),
        wide,
        inward,
    ))?;
    if inward & 1 == 1 {
        let (last, _) = synthesized(&[if wide {
            OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
                value: first,
                base: first,
                displacement: 8,
            })
        } else {
            OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
                value: first,
                base: first,
                displacement: 8,
            })
        }])?;
        records.extend(last);
    }
    let mut copied: BTreeMap<usize, usize> = BTreeMap::new();
    let mut copied_order = Vec::new();
    // A block that falls through to a step the copies place elsewhere gets
    // an explicit jump there: (row in the new record, step it reaches).
    let mut joined: Vec<(usize, usize)> = Vec::new();
    let falls = |opcode: Opcode| {
        !matches!(
            opcode,
            Opcode::Jump | Opcode::BrTable32 | Opcode::Ret | Opcode::Trap
        )
    };
    for (local, frame) in frames.iter().enumerate() {
        if !inside[local] {
            continue;
        }
        copied.insert(local, records.len());
        copied_order.push(local);
        records.push(record_of(frame));
        let next = local + 1;
        if falls(frame.opcode()) && next < frames.len() && !inside[next] {
            joined.push((records.len(), next));
            records.push(InstructionRecord {
                advance: 5,
                opcode: Opcode::Jump,
                operand_offset: 1,
                operands: vec![0; 4],
            });
        }
    }
    for &(_, target) in &joined {
        if !exits.contains(&(target as u32)) {
            exits.push(target as u32);
        }
    }
    let mut exit_at: Vec<usize> = Vec::new();
    for (ordinal, _) in exits.iter().enumerate() {
        exit_at.push(records.len());
        let mut rows = moves(&words, stack, -array, false, None, wide, outward);
        rows.push(OpCode::Xconst32(operands::Xconst32 {
            into: first,
            immediate: ordinal as i32,
        }));
        rows.push(if wide {
            OpCode::XStore64LeO64(operands::XStore64LeO64 {
                value: first,
                base: stack,
                displacement: -array,
            })
        } else {
            OpCode::XStore64LeO32(operands::XStore64LeO32 {
                value: first,
                base: stack,
                displacement: -array,
            })
        });
        rows.push(OpCode::Ret(operands::Ret {}));
        let (built, _) = synthesized(&rows)?;
        records.extend(built);
    }
    let mut new_starts = Vec::with_capacity(records.len() + 1);
    let mut pc = 0_u32;
    for held in &records {
        new_starts.push(pc);
        pc += u32::from(held.advance);
    }
    // Branches of the copied frames land on the copies or on the exits.
    for &local in &copied_order {
        let index = copied[&local];
        let old_start = starts[local];
        let new_start = new_starts[index];
        for (at, origin) in displacements(&records[index]) {
            let target = (i64::from(old_start)
                + i64::from(origin)
                + i64::from(read_i32(&records[index].operands, at)))
                as u32;
            let target_local =
                *at_pc.get(&target).ok_or("a branch lands between frames")?;
            let landing = match copied.get(&target_local) {
                Some(&copy) => new_starts[copy],
                None => {
                    let ordinal = exits
                        .iter()
                        .position(|&exit| exit == target_local as u32)
                        .ok_or("an exit with no stub")?;
                    new_starts[exit_at[ordinal]]
                }
            };
            let displacement =
                i64::from(landing) - i64::from(new_start) - i64::from(origin);
            write_i32(&mut records[index].operands, at, displacement as i32);
        }
    }
    for &(index, target) in &joined {
        let ordinal = exits
            .iter()
            .position(|&exit| exit == target as u32)
            .ok_or("a fall with no stub")?;
        let displacement = i64::from(new_starts[exit_at[ordinal]])
            - i64::from(new_starts[index]);
        write_i32(&mut records[index].operands, 0, displacement as i32);
    }
    let stream = InstructionStream::try_encoded(&records)
        .map_err(|error| format!("new record: {error:?}"))?;
    let mut relocations = Vec::new();
    for relocation in function.relocations() {
        let (local, operand) =
            field(&starts, &frames, relocation.place_offset)?;
        let Some(&index) = copied.get(&local) else {
            continue;
        };
        relocations.push(Relocation {
            offset: stream
                .operand_wire_offset(executable::OperandSite {
                    instruction: index,
                    operand,
                })
                .ok_or("relocation operand")?,
            place_offset: new_starts[index]
                + (relocation.place_offset - starts[local]),
            ..relocation.clone()
        });
    }
    let outlined = Function::defined(DefinedFunction {
        alignment: function.alignment(),
        call_conv: function.call_conv(),
        linkage: executable::Linkage::Local,
        name: outlined_name(new_record, function.name(), header),
        params: vec![executable::AbiParam::normal(if wide {
            executable::ScalarType::I64
        } else {
            executable::ScalarType::I32
        })],
        relocations,
        returns: Vec::new(),
        stream,
    });
    // The record it came from: its header jumps to the stub at its end.
    let mut kept: Vec<InstructionRecord> =
        frames.iter().map(record_of).collect();
    let header_index = header as usize;
    let stub_start = pc_end(&starts);
    // The header block's frames become one jump and one-byte fillers of
    // equal size; a header shorter than a jump takes the loop frames after
    // it too, all of them dead in this record now.
    let mut block_end = shape.blocks[looped.header as usize].end as usize;
    let jump = InstructionRecord {
        advance: 5,
        opcode: Opcode::Jump,
        operand_offset: 1,
        operands: vec![0; 4],
    };
    let mut span: u32 = (header_index..block_end)
        .map(|index| u32::from(kept[index].advance))
        .sum();
    while span < u32::from(jump.advance)
        && block_end < kept.len()
        && inside[block_end]
    {
        span += u32::from(kept[block_end].advance);
        block_end += 1;
    }
    if span < u32::from(jump.advance) {
        return Err("the loop header is shorter than a jump".into());
    }
    let nop = InstructionRecord {
        advance: 1,
        opcode: Opcode::Nop,
        operand_offset: 1,
        operands: Vec::new(),
    };
    let mut replaced = vec![jump];
    for _ in 0..span - 5 {
        replaced.push(nop.clone());
    }
    let overwritten: BTreeSet<u32> = (header_index..block_end)
        .map(|index| starts[index])
        .collect();
    // Frames after the header keep their indices: the splice changes the
    // count, so every later index moves by the same amount.
    let shift = replaced.len() as isize - (block_end - header_index) as isize;
    kept.splice(header_index..block_end, replaced);
    // Displacement of the jump: to the stub.
    let jump_start = starts[header_index];
    write_i32(
        &mut kept[header_index].operands,
        0,
        (stub_start as i64 - i64::from(jump_start)) as i32,
    );
    // The stub.
    let mut rows = moves(&words, stack, -array, false, None, wide, inward);
    rows.push(OpCode::Xmov(operands::Xmov {
        into: first,
        from: stack,
    }));
    rows.push(if wide {
        OpCode::Xsub64U32(operands::Xsub64U32 {
            into: first,
            from: first,
            immediate: words.bytes,
        })
    } else {
        OpCode::Xsub32U32(operands::Xsub32U32 {
            into: first,
            from: first,
            immediate: words.bytes,
        })
    });
    rows.push(OpCode::Call(operands::Call { record: new_record }));
    rows.extend(moves(
        &words,
        stack,
        -array,
        true,
        Some(Register::named(0).ok_or("register")?),
        wide,
        outward,
    ));
    rows.push(if wide {
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: first,
            base: stack,
            displacement: -array,
        })
    } else {
        OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: first,
            base: stack,
            displacement: -array,
        })
    });
    let (stub, stub_relocations) = synthesized(&rows)?;
    let call_index = stub
        .iter()
        .position(|held| held.opcode == Opcode::Call)
        .ok_or("stub call")?;
    // The table: one trampoline per exit, each reading r0 back and jumping on.
    let arms: Vec<Option<u32>> =
        (0..exits.len().max(1)).map(|_| Some(0)).collect();
    let mut table = synthesized(&[OpCode::BrTable32(operands::BrTable32 {
        index: first,
        arms: &arms,
    })])?
    .0
    .remove(0);
    let reload = if wide {
        OpCode::XLoad64LeO64(operands::XLoad64LeO64 {
            value: first,
            base: stack,
            displacement: 8 - array,
        })
    } else {
        OpCode::XLoad64LeO32(operands::XLoad64LeO32 {
            value: first,
            base: stack,
            displacement: 8 - array,
        })
    };
    let mut trampolines = Vec::new();
    for _ in 0..exits.len().max(1) {
        let rows = if outward & 1 == 1 {
            vec![reload, OpCode::Jump(operands::Jump { target: 0 })]
        } else {
            vec![OpCode::Jump(operands::Jump { target: 0 })]
        };
        let (built, _) = synthesized(&rows)?;
        trampolines.push(built);
    }
    let mut stub_pc = stub_start;
    let mut stub_starts = Vec::new();
    for held in &stub {
        stub_starts.push(stub_pc);
        stub_pc += u32::from(held.advance);
    }
    let table_start = stub_pc;
    stub_pc += u32::from(table.advance);
    let mut trampoline_starts = Vec::new();
    for built in &trampolines {
        trampoline_starts.push(stub_pc);
        for held in built {
            stub_pc += u32::from(held.advance);
        }
    }
    for (arm, (at, origin)) in displacements(&table).into_iter().enumerate() {
        let landing = trampoline_starts[arm.min(trampoline_starts.len() - 1)];
        write_i32(
            &mut table.operands,
            at,
            (i64::from(landing) - i64::from(table_start) - i64::from(origin))
                as i32,
        );
    }
    for (ordinal, built) in trampolines.iter_mut().enumerate() {
        let exit = exits.get(ordinal).copied().unwrap_or(exits[0]);
        let jump = built.len() - 1;
        let jump_start = trampoline_starts[ordinal]
            + built[..jump]
                .iter()
                .map(|held| u32::from(held.advance))
                .sum::<u32>();
        let landing = starts[exit as usize];
        write_i32(
            &mut built[jump].operands,
            0,
            (i64::from(landing) - i64::from(jump_start)) as i32,
        );
    }
    let base_index = kept.len();
    kept.extend(stub);
    kept.push(table);
    for built in trampolines {
        kept.extend(built);
    }
    let stream = InstructionStream::try_encoded(&kept)
        .map_err(|error| format!("rewritten record: {error:?}"))?;
    let mut relocations: Vec<Relocation> = Vec::new();
    for relocation in function.relocations() {
        let (local, operand) =
            field(&starts, &frames, relocation.place_offset)?;
        if overwritten.contains(&starts[local]) {
            continue;
        }
        let instruction = if local >= header_index {
            (local as isize + shift) as usize
        } else {
            local
        };
        relocations.push(Relocation {
            offset: stream
                .operand_wire_offset(executable::OperandSite {
                    instruction,
                    operand,
                })
                .ok_or("relocation operand")?,
            ..relocation.clone()
        });
    }
    for relocation in stub_relocations {
        let index = base_index + call_index;
        relocations.push(Relocation {
            offset: stream
                .operand_wire_offset(executable::OperandSite {
                    instruction: index,
                    operand: 0,
                })
                .ok_or("stub relocation")?,
            // The synthesized call measures its field from its frame start.
            place_offset: stub_starts[call_index],
            name: outlined_name(new_record, function.name(), header),
            target_index: new_record,
            ..relocation
        });
    }
    let rewritten = Function::defined(DefinedFunction {
        alignment: function.alignment(),
        call_conv: function.call_conv(),
        linkage: function.linkage(),
        name: function.name().to_owned(),
        params: function.params().to_vec(),
        relocations,
        returns: function.returns().to_vec(),
        stream,
    });
    let mut rebuilt = Image::empty(image.entry());
    for data in image.data() {
        rebuilt.push_data(data.clone());
    }
    for (index, held) in image.functions().iter().enumerate() {
        let mut held = if index == record as usize {
            rewritten.clone()
        } else {
            held.clone()
        };
        // Call-site requests keep their counters.
        if index == record as usize {
            for (local, frame) in frames.iter().enumerate() {
                if overwritten.contains(&starts[local])
                    || frame.requested() == polyasm_format::ir::Request::NONE
                {
                    continue;
                }
                held.request_call_site(starts[local], frame.requested());
            }
        }
        rebuilt.push_function(held);
    }
    rebuilt.push_function(outlined);
    module.sections[position] = executable::encode(&rebuilt)
        .map_err(|error| format!("encode: {error:?}"))?;
    // The domain names every executable record by a fallback of its own.
    let mut fallback = module
        .functions
        .get(record as usize)
        .and_then(|domain| domain.code().first().cloned())
        .ok_or("the record has no domain fallback")?;
    if fallback.opcode != polyasm::Opcode::PortableFallback {
        return Err("the record has no domain fallback".into());
    }
    fallback.immediate = i64::from(new_record);
    module
        .push_function(polyasm::Function::defined(polyasm::Definition {
            code: vec![fallback],
            name: outlined_name(new_record, function.name(), header),
            params: Vec::new(),
            registers: Vec::new(),
            result: None,
        }))
        .ok_or("domain functions")?;
    let bytes = polyasm::encode(&module)
        .map_err(|error| format!("container encode: {error:?}"))?;
    Ok(Outlined {
        bytes,
        record: new_record,
        words: words.bytes,
        exits,
    })
}

fn pc_end(starts: &[u32]) -> u32 {
    starts.last().copied().unwrap_or(0)
}

/// The name of an outlined record: the image keeps its records sorted by
/// name, and `~` with the record number sorts every outlined record after
/// every compiled one and after each other.
fn outlined_name(record: u32, origin: &str, header: u32) -> String {
    format!("~{record:010}.{origin}.{header}")
}

/// The frame whose operand bytes hold the field placed at `place`, and the
/// operand byte the field begins at.
fn field(
    starts: &[u32],
    frames: &[executable::Instruction<'_>],
    place: u32,
) -> Result<(usize, usize), String> {
    let local = starts
        .partition_point(|&start| start <= place)
        .checked_sub(1)
        .ok_or("relocation before the body")?;
    let frame = frames.get(local).ok_or("relocation past the body")?;
    let operand = place
        .checked_sub(starts[local] + u32::from(frame.operand_offset()))
        .ok_or("relocation in a header")?;
    Ok((local, operand as usize))
}

/// The registers of [`crate::lift::ir::FILE`] one step reads and the ones it
/// writes for certain. A call reads what its callee reads and writes what
/// its callee changes; a call nothing names reads
/// every register and writes none.
fn effect(
    program: &polytime_core::portable::decode::Program,
    record: u32,
    local: u32,
    step: &polytime_core::portable::decode::Instruction,
    regions: &BTreeMap<u32, crate::lift::ir::Region>,
    parameters: &BTreeMap<u32, Vec<bool>>,
) -> (u128, u128) {
    use polyasm_format::{
        bank::Bank,
        ir::{Program as _, Site},
        written::{Field, Written},
    };
    let every = (1_u128 << crate::lift::ir::FILE) - 1;
    let bit = |slot: usize| -> u128 {
        let (Some(register), Some(bank)) = (
            step.regs.get(slot).copied().flatten(),
            step.opcode.banks().slots().get(slot).copied().flatten(),
        ) else {
            return 0;
        };
        let file = match bank {
            Bank::Integer => 0,
            Bank::Float => 1,
            Bank::Vector => 2,
        };
        1_u128 << (file * REGISTERS + usize::from(register.number()))
    };
    let named: u128 =
        (0..step.regs.len()).map(bit).fold(0, |all, one| all | one);
    let stack = 1_u128 << STACK;
    match polyasm_format::written::written(step.opcode) {
        Written::Called => {
            let callee = matches!(
                step.opcode,
                Opcode::Call
                    | Opcode::Call1
                    | Opcode::Call2
                    | Opcode::Call3
                    | Opcode::Call4
                    | polyasm_format::operator_rows!()
            )
            .then(|| {
                program.callee(Site {
                    record,
                    index: local,
                })
            })
            .flatten();
            let (Some(callee), true) =
                (callee, step.opcode != Opcode::CallIndirect)
            else {
                return (every, 0);
            };
            let (Some(region), Some(read)) =
                (regions.get(&callee), parameters.get(&callee))
            else {
                return (every, 0);
            };
            let mut uses = named;
            let mut defs = 0;
            for (position, &reads) in
                read.iter().enumerate().take(crate::lift::ir::FILE)
            {
                if reads {
                    uses |= 1 << position;
                }
                if !region.transparent.get(position).copied().unwrap_or(true) {
                    defs |= 1 << position;
                }
            }
            // A call moves its named registers into the first ones before it
            // enters.
            let moved = match step.opcode {
                Opcode::Call1 | polyasm_format::operator_rows!() => 1,
                Opcode::Call2 => 2,
                Opcode::Call3 => 3,
                Opcode::Call4 => 4,
                _ => 0,
            };
            for position in 0..moved {
                uses &= !(1 << position);
            }
            uses |= named;
            (uses, defs)
        }
        Written::Unnamed => {
            let mut saved = 0_u128;
            if step.opcode.operand_layout() == OperandLayout::TwoU16 {
                for index in 0..u32::BITS {
                    if step.aux >> index & 1 == 1
                        && let Some(register) =
                            polyasm_format::saved::named(index)
                    {
                        saved |= 1 << register.number();
                    }
                }
            }
            match polyasm_format::frame::frame(step.opcode) {
                Some(polyasm_format::frame::Frame::Release) => {
                    (stack, saved | stack)
                }
                _ => (stack | saved | named, stack),
            }
        }
        Written::One(field) => {
            let written = match field {
                Field::IntoHigh => bit(1),
                _ => bit(0),
            };
            let uses = if field == Field::Lhs {
                named
            } else {
                named & !written
            };
            (uses, written)
        }
        Written::Halves { .. } => {
            let written = bit(0) | bit(1);
            (named & !written, written)
        }
        _ if step.opcode == Opcode::Ret => {
            // A return hands its caller the results and the saved bank.
            let answers = crate::lift::raise::answers(program, record);
            let read = answers
                .iter()
                .enumerate()
                .filter(|(_, held)| **held)
                .fold(stack, |all, (position, _)| all | 1 << position);
            (read, 0)
        }
        _ => (named, 0),
    }
}

/// The registers live as each block of a body begins.
fn liveness(
    program: &polytime_core::portable::decode::Program,
    record: u32,
    shape: &Shape,
    regions: &BTreeMap<u32, crate::lift::ir::Region>,
    parameters: &BTreeMap<u32, Vec<bool>>,
) -> Vec<u128> {
    let summaries: Vec<(u128, u128)> = shape
        .blocks
        .iter()
        .map(|block| {
            let (mut uses, mut defs) = (0_u128, 0_u128);
            for local in block.start..block.end {
                let Some(step) = program.at(shape.first + local) else {
                    continue;
                };
                let (read, written) =
                    effect(program, record, local, step, regions, parameters);
                uses |= read & !defs;
                defs |= written;
            }
            (uses, defs)
        })
        .collect();
    let mut live = vec![0_u128; shape.blocks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (index, block) in shape.blocks.iter().enumerate().rev() {
            let out = block
                .successors
                .iter()
                .fold(0_u128, |all, &(target, _)| all | live[target as usize]);
            let (uses, defs) = summaries[index];
            let entering = uses | (out & !defs);
            if entering != live[index] {
                live[index] = entering;
                changed = true;
            }
        }
    }
    live
}
