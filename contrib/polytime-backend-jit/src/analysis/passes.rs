//! What this generator removes before it writes an image.
//!
//! Every pass reads and rewrites the one step array [`crate::analysis::steps`]
//! opened. A pass never moves a step: it clears the step's liveness, retargets
//! a transfer at another step's index, or replaces a step's instruction in
//! place. Emission is what turns liveness and indices into bytes, so a pass
//! never has to know what a program counter will be.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::bank::Bank;
use ::polyasm_format::executable::{ByteOrder, Opcode, OperandLayout};
use ::polyasm_format::register::{Banked, Register};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use crate::analysis::{
    metrics::Metrics,
    options::ShapeOptions,
    steps::{Bodies, Body, Step},
};
use crate::consts::{MINIMUM_SWEEPS, UNGUARDED_ADDRESS_BYTES};

pub use ::polyasm_format::access::{Access, AddressFamily, Direction, Value};

/// Answers the access one opcode performs, when it is one this pass reads.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it
/// rather than derived here: an earlier form of this pass divided the opcode
/// tag by a family width of its own, which is a second statement of the
/// registry's layout and a second thing to get wrong when the registry grew.
///
/// What stays this pass's own is which of those answers it will act on. Only
/// the families whose address is a base register and a four-byte
/// displacement are answered. A guarded access carries a bound this pass has
/// no register to compare against, and the eight-byte families form an
/// address this pass's cell model does not distinguish from the four-byte one
/// through the same base, so both are left alone rather than folded in
/// silently.
pub fn access(opcode: Opcode) -> Option<Access> {
    ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == UNGUARDED_ADDRESS_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && matches!(shape.value, Value::Integer { .. } | Value::Float)
            && !matches!(shape.order, Some(ByteOrder::Big))
    })
}

/// Answers the register one step's first slot names.
///
/// Slot zero is the value at every access the registry declares: an integer
/// load answers `integers(2)`, a float one `two(Float, Integer)` and a vector
/// one `two(Vector, Integer)`. So which file the value belongs to and which
/// the address does are the registry's answer and not something read off the
/// opcode's spelling.
///
/// A slot the registry leaves unnamed answers nothing. An atomic store names
/// no destination and leaves its first slot empty, and a step like that writes
/// something this cannot name rather than register zero.
fn names_first(step: &Step) -> Option<Banked> {
    let bank = (*step.opcode.banks().slots().first()?)?;
    Some(Banked::new(bank, Register::new(*step.regs.first()?)))
}

/// Answers the vector access one opcode performs, when it is one.
///
/// Deliberately apart from [`access`] and never folded into it. That answer is
/// what [`forward_memory`] builds cells out of, and a cell carries the bytes
/// one register holds, which a vector is wider than.
///
/// It is not the only thing keeping a vector out of an integer copy. A cell
/// carries the file it holds and [`copying`] answers nothing for the vector
/// file, so a vector cell could be built and still never be answered out of.
/// This is the outer of the two: the pass never sees a vector at all, and the
/// inner one holds if it ever does.
///
/// Only a plain move is answered. A widening load defines more bytes than it
/// reads, and the walk hands a machine one destination and one address with
/// no room to say that, so those are left for a machine to be asked about
/// through a directive that can carry it.
pub fn vector_access(opcode: Opcode) -> Option<Access> {
    ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == UNGUARDED_ADDRESS_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && !matches!(shape.order, Some(ByteOrder::Big))
            && matches!(
                shape.value,
                Value::Vector {
                    lane_bytes,
                    lane_register_bytes,
                    ..
                } if lane_bytes == lane_register_bytes
            )
    })
}

/// What one step writes into the register file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Written {
    /// Nothing in the file changed.
    None,
    /// Exactly this register of this file changed.
    One(Banked),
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
        return if matches!(access.direction, Direction::Read) {
            names_first(step).map_or(Written::Unknown, Written::One)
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
        | OperandLayout::ThreeRegisters => {
            names_first(step).map_or(Written::Unknown, Written::One)
        }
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
        let window = bodies.window(body);
        let reachable = window
            .iter()
            .any(|step| step.live && (step.reads_frame() || step.calls()));
        if reachable {
            continue;
        }
        let Some(frames) = Some(
            window
                .iter()
                .filter(|step| step.live && step.frames())
                .count(),
        )
        .filter(|frames| *frames != 0)
        .and_then(u32::try_from_usize) else {
            continue;
        };
        elided.push((position, Bodies::range(body), frames));
    }
    for (position, range, frames) in elided {
        let Some(window) = bodies.steps_mut().get_mut(range) else {
            continue;
        };
        for step in window {
            if step.frames() {
                step.live = false;
            }
        }
        let Some(body) = bodies.bodies_mut().get_mut(position) else {
            continue;
        };
        body.frame_elided = true;
        metrics.frames_elided += 1;
        metrics.frame_steps_removed += frames;
    }
}

/// Answers the step a jump at `target` really reaches.
fn follow(bodies: &Bodies, target: Option<u32>, limit: usize) -> Option<u32> {
    let mut cursor = bodies.live_at(target);
    for _ in 0..limit {
        let at = cursor?;
        let step = bodies.steps().get(at.to_usize())?;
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
/// with the link register is give it straight back.
///
/// An entry that names registers is not nothing. PolyASM spells the move of
/// a caller's registers into the argument bank as part of the entry itself,
/// so a thunk whose entry names any is a thunk that *rearranges* before it
/// enters, and a caller reaching past it enters with its own registers still
/// where they were. That is answered here as "not a thunk", because there is
/// nothing to reach past to.
fn thunked(bodies: &Bodies, body: &Body) -> Option<u32> {
    let mut live = bodies.window(body).iter().filter(|step| step.live);
    let entered = live.next()?;
    let returns = live.next()?;
    if live.next().is_some()
        || returns.opcode != Opcode::Ret
        || !entered.calls()
        || !entered.reads_target()
        || entered.call_arguments() != 0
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
/// to learn a destination the first jump names, and a call into a
/// body that only returns costs an entry and a return for nothing at all.
///
/// "For nothing at all" holds only of an entry that names no registers. The
/// format's `Call1` through `Call4` carry the move of the caller's registers
/// into the argument bank inside the entry, and the argument bank is where
/// the caller reads its answer back from, so an entry into a body that only
/// returns is how the format spells "put these registers where an answer is
/// read from". Dropping one of those dropped the move and left the caller
/// reading whatever it had passed in: a `&str` came back as the two stack
/// slots its pair had been built in, and the length among them was above
/// `isize::MAX`, which is a capacity overflow and a guest that ends itself.
/// Only an entry naming no registers is dropped, and only a thunk whose entry
/// names none is reached past.
///
/// Each step is proven against the arena where it is read rather than once at
/// entry, because this walk rewrites the arena as it goes: a step reached
/// later follows a chain an earlier rewrite shortens, and a window
/// taken at entry would freeze the arena and thread fewer transfers.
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
        let Some(step) = bodies.steps().get(index) else {
            break;
        };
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
        let Some(step) = bodies.steps_mut().get_mut(index) else {
            break;
        };
        step.target = threaded;
        if calls {
            metrics.calls_threaded += 1;
        } else {
            metrics.jumps_threaded += 1;
        }
    }
    let mut dropped = Vec::new();
    for index in 0..bodies.steps().len() {
        let Some(step) = bodies.steps().get(index) else {
            continue;
        };
        if !step.live {
            continue;
        }
        if step.opcode == Opcode::Jump {
            let next = u32::try_from_usize(index)
                .and_then(|at| at.checked_add(1))
                .and_then(|after| bodies.live_at(Some(after)));
            let same = next.is_some_and(|next| {
                bodies.bodies().iter().any(|body| {
                    let range = Bodies::range(body);
                    range.contains(&index) && range.contains(&next.to_usize())
                })
            });
            if same && next.is_some() && next == step.target {
                dropped.push((index, false));
            }
            continue;
        }
        if let Some(target) = step.target
            && step.calls()
            && step.call_arguments() == 0
            && !reads_link
        {
            let entered = body_at(bodies, target);
            let returns = entered.is_some_and(|body| {
                bodies
                    .window(body)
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
        let Some(step) = bodies.steps_mut().get_mut(index) else {
            continue;
        };
        step.live = false;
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
        if !range.contains(&entry.to_usize()) {
            continue;
        }
        pending.push((entry, range.clone()));
        while let Some((index, range)) = pending.pop() {
            let Some(seen) = reached.get_mut(index.to_usize()) else {
                continue;
            };
            if *seen {
                continue;
            }
            *seen = true;
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                continue;
            };
            if let Some(target) = bodies.live_at(step.target)
                && range.contains(&target.to_usize())
            {
                pending.push((target, range.clone()));
            }
            let arms: Vec<Option<u32>> = bodies
                .table(step)
                .iter()
                .map(|arm| bodies.live_at(*arm))
                .collect();
            for arm in arms.into_iter().flatten() {
                if range.contains(&arm.to_usize()) {
                    pending.push((arm, range.clone()));
                }
            }
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                continue;
            };
            if !step.closes()
                && let Some(next) =
                    index.checked_add(1).and_then(|at| bodies.live_at(Some(at)))
                && range.contains(&next.to_usize())
            {
                pending.push((next, range.clone()));
            }
        }
    }
    for (step, reached) in bodies.steps_mut().iter_mut().zip(&reached) {
        if step.live && !reached {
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
            let Some(jump) = bodies.steps().get(bottom) else {
                continue;
            };
            if !jump.live || jump.opcode != Opcode::Jump {
                continue;
            }
            let Some(header) = bodies.live_at(jump.target) else {
                continue;
            };
            if header.to_usize() >= bottom
                || !range.contains(&header.to_usize())
            {
                continue;
            }
            let Some(head) = bodies.steps().get(header.to_usize()) else {
                continue;
            };
            if !head.branches() {
                continue;
            }
            let exit = u32::try_from_usize(bottom)
                .and_then(|at| at.checked_add(1))
                .and_then(|after| bodies.live_at(Some(after)));
            if exit.is_none() || bodies.live_at(head.target) != exit {
                continue;
            }
            let Some(first) = header
                .checked_add(1)
                .and_then(|after| bodies.live_at(Some(after)))
            else {
                continue;
            };
            if first.to_usize() > bottom {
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
        let Some(step) = bodies.steps_mut().get_mut(bottom) else {
            continue;
        };
        step.target = Some(first);
        metrics.loops_rotated += 1;
    }
}

/// One cell of the linear memory a straight run knows the value of.
#[derive(Copy, Clone, Debug)]
struct Cell {
    family: AddressFamily,
    base: u8,
    offset: i64,
    width: u8,
    /// The register whose value the cell holds, and the file it is in.
    ///
    /// The file is carried and not assumed. A float load and an integer load
    /// of the same eight bytes at the same base and offset agree on every
    /// other field of this cell, so a cell that named its register by number
    /// alone let the second be answered out of the first: the rewrite is an
    /// `Xmov`, which reads the integer file, and the number it is handed is
    /// a float register. Nothing about that is a vector problem; it is what a
    /// cell without a file does to the float bank.
    held: Banked,
    /// Whether that register is exactly what a load would answer.
    whole: bool,
    /// The store that wrote the cell, when nothing has read it since, and
    /// `None` once a load or an overlapping store has cleared it.
    store: Option<u32>,
}

impl Cell {
    #[inline]
    fn overlaps(&self, offset: i64, width: u8) -> bool {
        let end = self.offset.saturating_add(self.width.to_i64());
        offset < end && self.offset < offset.saturating_add(width.to_i64())
    }
}

/// Answers a reload from the register the value sits in, and drops a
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
        for (index, step) in Bodies::range(body).zip(bodies.window(body)) {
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
                Some(memory) if matches!(memory.direction, Direction::Read) => {
                    let base = step.regs[1];
                    let offset = step.immediate;
                    let Some(answered) = names_first(step) else {
                        cells.clear();
                        continue;
                    };
                    let hit = cells.iter().position(|cell| {
                        cell.family == memory.family
                            && cell.base == base
                            && cell.offset == offset
                            && cell.width == memory.width
                            && cell.held.bank == answered.bank
                    });
                    for cell in cells.iter_mut() {
                        if cell.base != base
                            || cell.overlaps(offset, memory.width)
                        {
                            cell.store = None;
                        }
                    }
                    let held = hit
                        .filter(|_| options.forward_loads)
                        .and_then(|hit| cells.get_mut(hit));
                    if let Some(cell) = held {
                        forwarded.push((index, cell.held, cell.whole));
                        cell.held = answered;
                        cell.whole = true;
                    } else {
                        cells.retain(|cell| {
                            cell.held != answered
                                && !(answered.bank == Bank::Integer
                                    && cell.base == answered.register.number())
                        });
                        push_cell(
                            &mut cells,
                            options.forward_cells,
                            Cell {
                                family: memory.family,
                                base,
                                offset,
                                width: memory.width,
                                held: answered,
                                whole: true,
                                store: None,
                            },
                        );
                    }
                }
                Some(memory) => {
                    let base = step.regs[1];
                    let offset = step.immediate;
                    let Some(stored) = names_first(step) else {
                        cells.clear();
                        continue;
                    };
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
                            held: stored,
                            whole: memory.width == 8,
                            store: u32::try_from(index).ok(),
                        },
                    );
                }
                None => match written(step) {
                    Written::None => {}
                    Written::One(named) => cells.retain(|cell| {
                        cell.held != named
                            && !(named.bank == Bank::Integer
                                && cell.base == named.register.number())
                    }),
                    Written::Unknown => cells.clear(),
                },
            }
        }
    }
    for (index, held, whole) in forwarded {
        let Some(destination) =
            bodies.steps().get(index).map(|step| step.regs[0])
        else {
            continue;
        };
        if whole && destination == held.register.number() {
            let Some(step) = bodies.steps_mut().get_mut(index) else {
                continue;
            };
            step.live = false;
        } else {
            let Some(opcode) = copying(held.bank, whole) else {
                continue;
            };
            let regs = [destination, held.register.number(), 0, 0, 0, 0];
            bodies.rewrite(index, opcode, regs);
        }
        metrics.loads_forwarded += 1;
    }
    for index in dropped {
        let Some(step) = bodies.steps_mut().get_mut(index.to_usize()) else {
            continue;
        };
        if step.live {
            step.live = false;
            metrics.stores_removed += 1;
        }
    }
}

/// Answers the copy that moves one register of one file into another.
///
/// The file decides the instruction. A forwarded load is rewritten as a copy,
/// and `Xmov` reads the integer file: handing it a float register's number
/// moved whichever integer register shared that number, which is a value the
/// guest never asked for. A narrow forward is spelled as a zero extension and
/// that is an integer instruction and nothing else, so a narrow cell of any
/// other file answers nothing and its load is left alone.
///
/// The two arms that answer nothing cannot be reached by anything this pass
/// admits, and they are kept for what reaching them would mean. A cell
/// is never built from an access whose value is narrower than a register,
/// because such an access clears every cell before one is made, so a cell
/// that is not whole can only come from an access *wider* than a register.
/// That is a vector, and a vector is the one thing an integer copy must never
/// answer. Deleting these arms would leave the pass correct by coincidence
/// rather than by construction, which is what it is before a cell carried
/// its file at all.
const fn copying(bank: Bank, whole: bool) -> Option<Opcode> {
    Some(match (bank, whole) {
        (Bank::Integer, true) => Opcode::Xmov,
        (Bank::Integer, false) => Opcode::Zext32,
        (Bank::Float, true) => Opcode::Fmov,
        (Bank::Float, false) | (Bank::Vector, _) => return None,
    })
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
    // SAFETY: every body and every step in this arena entered through
    // `Bodies::push_body` or `Bodies::push_step`, both of which refuse once
    // the count would leave the `u32` numbering, so both lengths fit.
    unsafe {
        metrics.records = u32::from_usize_unchecked(bodies.bodies().len());
        metrics.steps_in = u32::from_usize_unchecked(bodies.steps().len());
    }
    for _ in 0..Ord::max(options.sweeps, MINIMUM_SWEEPS) {
        elide_frames(bodies, options, metrics);
        drop_identity_moves(bodies, options, metrics);
        thread_jumps(bodies, options, metrics);
        drop_unreachable(bodies, options, metrics);
        rotate_loops(bodies, options, metrics);
        forward_memory(bodies, options, metrics);
    }
    let live = bodies.steps().iter().filter(|step| step.live).count();
    // SAFETY: the live steps are a subset of the arena, which
    // `Bodies::push_step` proved fits the `u32` numbering.
    metrics.steps_out = unsafe { u32::from_usize_unchecked(live) };
}
