//! What this generator removes before it writes an image.
//!
//! Every pass reads and rewrites the one step array [`crate::steps`] opened.
//! A pass never moves a step: it clears the step's liveness, retargets a
//! transfer at another step's index, or replaces a step's instruction in
//! place. Emission is what turns liveness and indices into bytes, so a pass
//! never has to know what a program counter will be.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::executable::{Opcode, OperandLayout};

use crate::{
    metrics::Metrics,
    options::ShapeOptions,
    steps::{Bodies, Body, Step},
};

/// One access to the linear memory the guest addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Which addressing family the access names.
    pub family: u8,
    /// Whether the access reads.
    pub load: bool,
    /// Whether a load fills the register with the sign it read.
    pub signed: bool,
    /// How many bytes the access touches.
    pub width: u8,
    /// Whether the value a load answers is the whole register.
    pub whole: bool,
}

/// Answers the access one opcode performs, when it is one this pass reads.
///
/// Only the two register-plus-offset families are answered. The guarded
/// families carry their address as one packed immediate, which this pass has
/// no register to compare against, so they are left alone.
pub fn access(opcode: Opcode) -> Option<Access> {
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        return None;
    }
    let ordinal = tag - first;
    let local = ordinal % 10;
    let width = match local {
        0 | 1 | 6 => 1,
        2 | 3 | 7 => 2,
        4 | 8 => 4,
        _ => 8,
    };
    Some(Access {
        family: (ordinal / 10) as u8,
        load: local < 6,
        signed: local == 1 || local == 3,
        width,
        whole: local == 5 || local == 4 || local == 9 || local == 8,
    })
}

/// What one step writes into the register file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Written {
    /// Nothing in the file changed.
    None,
    /// Exactly this register changed.
    One(u8),
    /// Something changed that this pass cannot name.
    Unknown,
}

fn written(step: &Step) -> Written {
    if step.calls() {
        return Written::Unknown;
    }
    if matches!(step.opcode, Opcode::PushFrameSave | Opcode::PopFrameRestore) {
        return Written::Unknown;
    }
    if step.transfers() {
        return Written::None;
    }
    if let Some(access) = access(step.opcode) {
        return if access.load {
            Written::One(step.regs[0])
        } else {
            Written::None
        };
    }
    match step.opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::U32
        | OperandLayout::Byte
        | OperandLayout::Target
        | OperandLayout::JumpTable => Written::None,
        OperandLayout::Register
        | OperandLayout::RegisterTarget
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::FourRegisters
        | OperandLayout::ThreeRegisters => Written::One(step.regs[0]),
        _ => Written::Unknown,
    }
}

/// Drops the frame of every body nothing can reach the frame of.
///
/// A frame is addressable only through the frame pointer and the link
/// register, so a body that reads neither and enters nothing cannot observe
/// the slack it reserved. Four instructions then stand for an effect on a
/// stack no instruction of the body names.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "elide_frames",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn elide_frames(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.elide_frames {
        return;
    }
    let mut elided = Vec::new();
    for (position, body) in bodies.bodies().iter().enumerate() {
        let range = Bodies::range(body);
        let reachable = bodies.steps()[range.clone()]
            .iter()
            .any(|step| step.live && (step.reads_frame() || step.calls()));
        if reachable {
            continue;
        }
        let frames = bodies.steps()[range.clone()]
            .iter()
            .filter(|step| step.live && step.frames())
            .count();
        if frames == 0 {
            continue;
        }
        elided.push((position, range, frames as u32));
    }
    for (position, range, frames) in elided {
        for step in &mut bodies.steps_mut()[range] {
            if step.frames() {
                step.live = false;
            }
        }
        bodies.bodies_mut()[position].frame_elided = true;
        metrics.frames_elided += 1;
        metrics.frame_steps_removed += frames;
    }
}

/// Answers the step a jump at `target` really reaches.
fn follow(bodies: &Bodies, target: Option<u32>, limit: usize) -> Option<u32> {
    let mut cursor = bodies.live_at(target);
    for _ in 0..limit {
        let at = cursor?;
        let step = &bodies.steps()[at as usize];
        if step.opcode != Opcode::Jump || step.target.is_none() {
            return cursor;
        }
        let next = bodies.live_at(step.target);
        if next == cursor {
            return cursor;
        }
        cursor = next;
    }
    cursor
}

/// Answers whether one body does nothing but enter another and return.
///
/// A jump may not leave the body it sits in, so a body that stands between a
/// caller and what it wanted is written as an entry and a return. Reaching
/// past one costs the caller nothing, because the only thing the body did
/// with the link register was give it straight back.
fn thunked(bodies: &Bodies, body: &Body) -> Option<u32> {
    let mut live = bodies.steps()[Bodies::range(body)]
        .iter()
        .filter(|step| step.live);
    let entered = live.next()?;
    let returns = live.next()?;
    if live.next().is_some()
        || returns.opcode != Opcode::Ret
        || !entered.calls()
        || !entered.reads_target()
    {
        return None;
    }
    entered.target
}

/// Answers the body a call at `target` really enters.
fn follow_call(
    bodies: &Bodies,
    target: Option<u32>,
    limit: usize,
) -> Option<u32> {
    let mut cursor = bodies.live_at(target);
    for _ in 0..limit {
        let at = cursor?;
        let Some(body) = body_at(bodies, at) else {
            return cursor;
        };
        let Some(entered) = thunked(bodies, body) else {
            return cursor;
        };
        let next = bodies.live_at(Some(entered));
        if next == cursor || next.is_none() {
            return cursor;
        }
        cursor = next;
    }
    cursor
}

/// Answers the body one step index begins, when it begins one.
fn body_at(bodies: &Bodies, index: u32) -> Option<&Body> {
    bodies.bodies().iter().find(|body| body.first == index)
}

/// Retargets every transfer past the transfers it would land on.
///
/// A jump whose destination is another jump costs a fetch and a taken branch
/// to learn a destination the first jump already named, and a call into a
/// body that only returns costs an entry and a return for nothing at all.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "thread_jumps",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn thread_jumps(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.thread_jumps {
        return;
    }
    let reads_link = bodies
        .steps()
        .iter()
        .any(|step| step.live && step.opcode == Opcode::XmovLr);
    for index in 0..bodies.steps().len() {
        let step = &bodies.steps()[index];
        if !step.live || step.target.is_none() || !step.reads_target() {
            continue;
        }
        let calls = step.calls();
        let threaded = if calls {
            follow_call(bodies, step.target, options.thread_limit)
        } else {
            follow(bodies, step.target, options.thread_limit)
        };
        if threaded.is_none() || threaded == step.target {
            continue;
        }
        bodies.steps_mut()[index].target = threaded;
        if calls {
            metrics.calls_threaded += 1;
        } else {
            metrics.jumps_threaded += 1;
        }
    }
    let mut dropped = Vec::new();
    for index in 0..bodies.steps().len() {
        let step = &bodies.steps()[index];
        if !step.live {
            continue;
        }
        if step.opcode == Opcode::Jump {
            let next = bodies.live_at(Some(index as u32 + 1));
            let same = next.is_some_and(|next| {
                bodies.bodies().iter().any(|body| {
                    let range = Bodies::range(body);
                    range.contains(&index) && range.contains(&(next as usize))
                })
            });
            if same && next.is_some() && next == step.target {
                dropped.push((index, false));
            }
            continue;
        }
        if let Some(target) = step.target
            && step.calls()
            && !reads_link
        {
            let entered = body_at(bodies, target);
            let returns = entered.is_some_and(|body| {
                bodies.steps()[Bodies::range(body)]
                    .iter()
                    .filter(|step| step.live)
                    .map(|step| step.opcode)
                    .eq([Opcode::Ret])
            });
            if returns {
                dropped.push((index, true));
            }
        }
    }
    for (index, call) in dropped {
        bodies.steps_mut()[index].live = false;
        if call {
            metrics.calls_removed += 1;
        } else {
            metrics.jumps_removed += 1;
        }
    }
}

/// Drops every step nothing in its own body can reach.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "drop_unreachable",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn drop_unreachable(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.drop_unreachable {
        return;
    }
    let mut reached = Vec::new();
    reached.resize(bodies.steps().len(), false);
    let mut pending = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let Some(entry) = bodies.live_at(Some(body.first)) else {
            continue;
        };
        if !range.contains(&(entry as usize)) {
            continue;
        }
        pending.push((entry, range.clone()));
        while let Some((index, range)) = pending.pop() {
            if reached[index as usize] {
                continue;
            }
            reached[index as usize] = true;
            let step = &bodies.steps()[index as usize];
            if let Some(target) = bodies.live_at(step.target)
                && range.contains(&(target as usize))
            {
                pending.push((target, range.clone()));
            }
            let arms: Vec<Option<u32>> = bodies
                .table(step)
                .iter()
                .map(|arm| bodies.live_at(Some(*arm)))
                .collect();
            for arm in arms.into_iter().flatten() {
                if range.contains(&(arm as usize)) {
                    pending.push((arm, range.clone()));
                }
            }
            let step = &bodies.steps()[index as usize];
            if !step.closes()
                && let Some(next) = bodies.live_at(Some(index + 1))
                && range.contains(&(next as usize))
            {
                pending.push((next, range.clone()));
            }
        }
    }
    for (index, step) in bodies.steps_mut().iter_mut().enumerate() {
        if step.live && !reached[index] {
            step.live = false;
            metrics.unreachable_removed += 1;
        }
    }
}

/// Answers the branch that is taken exactly when `opcode` is not.
fn inverted(opcode: Opcode, regs: [u8; 6]) -> Option<(Opcode, [u8; 6])> {
    let swapped = [regs[1], regs[0], 0, 0, 0, 0];
    let (opcode, regs) = match opcode {
        Opcode::BrIf => (Opcode::BrIfNot, regs),
        Opcode::BrIfNot => (Opcode::BrIf, regs),
        Opcode::BrIfXeq32 => (Opcode::BrIfXneq32, regs),
        Opcode::BrIfXneq32 => (Opcode::BrIfXeq32, regs),
        Opcode::BrIfXeq64 => (Opcode::BrIfXneq64, regs),
        Opcode::BrIfXneq64 => (Opcode::BrIfXeq64, regs),
        Opcode::BrIfXslt32 => (Opcode::BrIfXslteq32, swapped),
        Opcode::BrIfXslteq32 => (Opcode::BrIfXslt32, swapped),
        Opcode::BrIfXult32 => (Opcode::BrIfXulteq32, swapped),
        Opcode::BrIfXulteq32 => (Opcode::BrIfXult32, swapped),
        Opcode::BrIfXslt64 => (Opcode::BrIfXslteq64, swapped),
        Opcode::BrIfXslteq64 => (Opcode::BrIfXslt64, swapped),
        Opcode::BrIfXult64 => (Opcode::BrIfXulteq64, swapped),
        Opcode::BrIfXulteq64 => (Opcode::BrIfXult64, swapped),
        _ => return None,
    };
    Some((opcode, regs))
}

/// Rewrites every top-tested loop to test at its bottom.
///
/// A loop written as a guard at the top and a jump at the bottom pays both on
/// every turn. The same loop pays one branch a turn when the bottom carries
/// the test, and the guard at the top stops being part of a turn at all.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "rotate_loops",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn rotate_loops(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.rotate_loops {
        return;
    }
    let mut rotations = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        for bottom in range.clone() {
            let jump = &bodies.steps()[bottom];
            if !jump.live || jump.opcode != Opcode::Jump {
                continue;
            }
            let Some(header) = bodies.live_at(jump.target) else {
                continue;
            };
            if header as usize >= bottom
                || !range.contains(&(header as usize))
            {
                continue;
            }
            let head = &bodies.steps()[header as usize];
            if !head.branches() {
                continue;
            }
            let exit = bodies.live_at(Some(bottom as u32 + 1));
            if exit.is_none() || bodies.live_at(head.target) != exit {
                continue;
            }
            let Some(first) = bodies.live_at(Some(header + 1)) else {
                continue;
            };
            if first as usize > bottom {
                continue;
            }
            let Some((opcode, regs)) = inverted(head.opcode, head.regs) else {
                continue;
            };
            rotations.push((bottom, opcode, regs, first));
        }
    }
    for (bottom, opcode, regs, first) in rotations {
        bodies.rewrite(bottom, opcode, regs);
        bodies.steps_mut()[bottom].target = Some(first);
        metrics.loops_rotated += 1;
    }
}

/// One cell of the linear memory a straight run already knows the value of.
#[derive(Copy, Clone, Debug)]
struct Cell {
    family: u8,
    base: u8,
    offset: i64,
    width: u8,
    /// The register whose value the cell holds.
    reg: u8,
    /// Whether that register is exactly what a load would answer.
    whole: bool,
    /// The store that wrote the cell, when nothing has read it since, and
    /// `None` once a load or an overlapping store has cleared it.
    store: Option<u32>,
}

impl Cell {
    #[inline]
    const fn overlaps(&self, offset: i64, width: u8) -> bool {
        let end = self.offset + self.width as i64;
        offset < end && self.offset < offset + width as i64
    }
}

/// Answers a reload from the register the value already sits in, and drops a
/// store nothing between it and its overwrite could read.
///
/// Two stores to one cell with nothing that reads memory between them leave
/// only the second observable, because a straight run reaches nothing that
/// could look. A call, a branch, a landing or an access this pass cannot
/// place all end the run.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "forward_memory",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn forward_memory(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.forward_loads && !options.drop_dead_stores {
        return;
    }
    bodies.mark_landings();
    let mut cells: Vec<Cell> = Vec::new();
    let mut forwarded = Vec::new();
    let mut dropped = Vec::new();
    for body in bodies.bodies() {
        cells.clear();
        for index in Bodies::range(body) {
            let step = &bodies.steps()[index];
            if !step.live {
                continue;
            }
            if step.landed || step.transfers() || step.calls() {
                cells.clear();
                if step.transfers() || step.calls() {
                    continue;
                }
            }
            match access(step.opcode) {
                Some(memory) if !memory.whole => cells.clear(),
                Some(memory) if memory.load => {
                    let base = step.regs[1];
                    let offset = step.immediate;
                    let hit = cells.iter().position(|cell| {
                        cell.family == memory.family
                            && cell.base == base
                            && cell.offset == offset
                            && cell.width == memory.width
                    });
                    for cell in cells.iter_mut() {
                        if cell.base != base
                            || cell.overlaps(offset, memory.width)
                        {
                            cell.store = None;
                        }
                    }
                    if let Some(hit) = hit.filter(|_| options.forward_loads) {
                        let cell = cells[hit];
                        forwarded.push((index, cell.reg, cell.whole));
                        cells[hit].reg = step.regs[0];
                        cells[hit].whole = true;
                    } else {
                        cells.retain(|cell| {
                            cell.reg != step.regs[0]
                                && cell.base != step.regs[0]
                        });
                        push_cell(
                            &mut cells,
                            options.forward_cells,
                            Cell {
                                family: memory.family,
                                base,
                                offset,
                                width: memory.width,
                                reg: step.regs[0],
                                whole: true,
                                store: None,
                            },
                        );
                    }
                }
                Some(memory) => {
                    let base = step.regs[1];
                    let offset = step.immediate;
                    let mut overwritten = None;
                    cells.retain(|cell| {
                        let same = cell.family == memory.family
                            && cell.base == base
                            && cell.offset == offset
                            && cell.width == memory.width;
                        if same {
                            overwritten = cell.store;
                        }
                        !same
                            && cell.base == base
                            && !cell.overlaps(offset, memory.width)
                    });
                    if let Some(overwritten) = overwritten
                        && options.drop_dead_stores
                    {
                        dropped.push(overwritten);
                    }
                    push_cell(
                        &mut cells,
                        options.forward_cells,
                        Cell {
                            family: memory.family,
                            base,
                            offset,
                            width: memory.width,
                            reg: step.regs[0],
                            whole: memory.width == 8,
                            store: u32::try_from(index).ok(),
                        },
                    );
                }
                None => match written(step) {
                    Written::None => {}
                    Written::One(register) => cells.retain(|cell| {
                        cell.reg != register && cell.base != register
                    }),
                    Written::Unknown => cells.clear(),
                },
            }
        }
    }
    for (index, reg, whole) in forwarded {
        let destination = bodies.steps()[index].regs[0];
        if whole && destination == reg {
            bodies.steps_mut()[index].live = false;
        } else {
            let opcode = if whole { Opcode::Xmov } else { Opcode::Zext32 };
            let regs = [destination, reg, 0, 0, 0, 0];
            bodies.rewrite(index, opcode, regs);
        }
        metrics.loads_forwarded += 1;
    }
    for index in dropped {
        let step = &mut bodies.steps_mut()[index as usize];
        if step.live {
            step.live = false;
            metrics.stores_removed += 1;
        }
    }
}

fn push_cell(cells: &mut Vec<Cell>, capacity: usize, cell: Cell) {
    if capacity == 0 {
        return;
    }
    if cells.len() >= capacity {
        cells.remove(0);
    }
    cells.push(cell);
}

/// Drops every move that names its own destination, and every no-operation.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "drop_identity_moves",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn drop_identity_moves(
    bodies: &mut Bodies,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) {
    if !options.drop_identity_moves {
        return;
    }
    for step in bodies.steps_mut() {
        if !step.live {
            continue;
        }
        let identity =
            step.opcode == Opcode::Xmov && step.regs[0] == step.regs[1];
        if identity || step.opcode == Opcode::Nop {
            step.live = false;
            metrics.moves_removed += 1;
        }
    }
}

/// Runs every pass the options turned on, as many times as they asked.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "run_passes",
    level = tracing::Level::INFO,
    skip(bodies, options, metrics),
))]
pub fn run(bodies: &mut Bodies, options: &ShapeOptions, metrics: &mut Metrics) {
    metrics.records = bodies.bodies().len() as u32;
    metrics.steps_in = bodies.steps().len() as u32;
    for _ in 0..options.sweeps.max(1) {
        elide_frames(bodies, options, metrics);
        drop_identity_moves(bodies, options, metrics);
        thread_jumps(bodies, options, metrics);
        drop_unreachable(bodies, options, metrics);
        rotate_loops(bodies, options, metrics);
        forward_memory(bodies, options, metrics);
    }
    metrics.steps_out =
        bodies.steps().iter().filter(|step| step.live).count() as u32;
}
