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
use ::polyasm_format::executable::{AtomicOperation, ByteOrder, Opcode};
use ::polyasm_format::frame::Frame;
use ::polyasm_format::register::Register;
use ::polyasm_format::written::{Written, writes_a_register, written};
use ::polytime_core::machine::Forwarded;
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use crate::analysis::{
    metrics::Metrics,
    options::ShapeOptions,
    steps::{self, Bodies, Body, Rewritten, Step},
};
use crate::consts::{
    LIVENESS_ROUNDS, MINIMUM_SWEEPS, SAVES_NOTHING, SWEEP_CEILING,
    UNGUARDED_ADDRESS_BYTES,
};

pub use ::polyasm_format::access::{
    Access, AddressFamily, Direction, Span, Value,
};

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
/// Answers whether one address is formed the way this pass's cell model reads.
///
/// Every family is named and the permitted ones are named **positively**.
/// This stood as `!matches!(family, Guarded)`, which is a permit written as a
/// refusal of one name: a family added to the registry joins the permitted
/// set by saying nothing, and this pass would fold cells through an address
/// it has never been told how to form. Named the other way round, a new
/// family is a compile error and stays outside until somebody puts it in.
///
/// `Indexed` is the first family to arrive since, and it arrived outside, the
/// way this is arranged for. Its address is a base, an index register shifted
/// by the row's scale, and a displacement; this pass's cells are keyed on a
/// base and a displacement alone, so a second register's contribution is
/// invisible to the key and two accesses that differ only in their index
/// would read as one cell. Folding it in is a change to the model and not a
/// name added here.
const fn formed_plainly(family: AddressFamily) -> bool {
    match family {
        AddressFamily::Offset | AddressFamily::Zero => true,
        AddressFamily::Guarded | AddressFamily::Indexed => false,
    }
}

pub fn access(opcode: Opcode) -> Option<Access> {
    ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == UNGUARDED_ADDRESS_BYTES
            && self::formed_plainly(shape.family)
            && matches!(shape.value, Value::Integer { .. } | Value::Float)
            && !matches!(shape.order, Some(ByteOrder::Big))
    })
}

/// One register named together with the file it indexes.
///
/// [`::polyasm_format::register::Banked`] states the file as a **type**, which
/// is what an operand struct needs: a row's `lhs` is a float register or an
/// integer one and never both, so the row's own declaration carries it and a
/// float register written into an integer field is a compile error.
///
/// This pass asks the other question. It reads the file off the registry
/// *beside* the register, and which file a given step writes is not known
/// until that step is in hand, so the answer varies per step and a type
/// parameter cannot carry it. The two are not the same statement and neither
/// stands in for the other.
///
/// The file is carried and never assumed. A float load and an integer load of
/// the same eight bytes at the same base and offset agree on every other
/// field, so a cell keyed by register number alone answers the one out of the
/// other.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Filed {
    /// The file the register indexes.
    bank: Bank,

    /// The slot of that file.
    register: Register,
}

/// Answers the register one step's first slot names.
///
/// Slot zero is the value at every access the registry declares: an integer
/// load answers `[Integer Integer]`, a float one `[Float Integer]` and a
/// vector one `[Vector Integer]`. So which file the value belongs to and which
/// the address does are the registry's answer and not something read off the
/// opcode's spelling.
///
/// A slot the registry leaves unnamed answers nothing. An atomic store names
/// no destination and leaves its first slot empty, and a step like that writes
/// something this cannot name rather than register zero.
fn names_first(step: &Step) -> Option<Filed> {
    let bank = (*step.opcode.banks().slots().first()?)?;
    Some(Filed {
        bank,
        register: (*step.regs.first()?)?,
    })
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
            && self::formed_plainly(shape.family)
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

/// Answers whether one step leaves guest memory changed where no cell of
/// this pass names it.
///
/// [`::polyasm_format::written`] answers what a row writes **into the
/// register file**, and that is one of the two questions [`forward_memory`]
/// asks of a step it could not place: an atomic add writes the register its
/// first slot names *and* the bytes its address names, so a reader that took
/// the register answer for the whole of it would keep a cell across a write
/// to the very bytes the cell holds.
///
/// The memory half is the registry's two memory columns read together —
/// [`::polyasm_format::access::access`] for the rows that touch one address
/// and [`runs_over_memory`] for the rows that touch a run of them. The
/// filtered [`access`] above is deliberately not what is asked: that one
/// answers only the addresses this pass's cells can be keyed on, and every
/// row it turns away is exactly a row whose writes this cannot see.
fn writes_memory(opcode: Opcode) -> bool {
    ::polyasm_format::access::access(opcode).is_some_and(|shape| {
        matches!(
            shape.direction,
            Direction::Write | Direction::ReadModifyWrite
        )
    }) || self::runs_over_memory(opcode)
}

/// Answers the cell one step leaves its result in, where the registry says
/// it writes exactly one register.
///
/// # The table that stood here
///
/// This crate answered the question itself: forty operand schemas listed by
/// hand, twenty-five of them answering *something changed that this pass
/// cannot name*. Every one of those twenty-five was a row the registry can
/// answer for — an atomic load writes the register its first slot names, a
/// guarded load does, a counted compare leaves a verdict in one, a
/// hundred-and-twenty-eight-bit constant materialises into one — and every
/// one of them was read by [`writes_cell`] as a cell to give up on and by
/// [`coalesce_carried_copies`] as a step whose write forbids a rename.
///
/// [`::polyasm_format::written::written`] is that answer, stated once by the
/// format that owns the registry and held there against the registry's own
/// size. Two readings this crate stated by hand were wrong in it: the schema
/// list called `TwoRegisters` a write of its first slot, which
/// `MemoryCopy8` and `MemoryCopy64` are not, and it called a counted
/// compare unnameable, which it is not.
///
/// # Why slot zero, and where that is checked
///
/// [`::polyasm_format::written::Written::One`] names an operand **field**,
/// and every field it can name — `into`, `value`, `lhs` and `answer` — is
/// the field the signature binds at slot zero. [`names_first`] is that slot
/// read together with the file the registry seats it in, which is the half
/// the field name cannot carry.
///
/// A row that writes two registers, one that writes registers no operand of
/// it names, and one that hands the file to a callee all answer nothing
/// here. They are not a shrug: each has a case of its own at every caller
/// below, because *writes a pair*, *writes the frame's own cell* and
/// *destroys whatever the convention lets a callee destroy* are three
/// different facts and a single `Unknown` made them one.
fn names_written(step: &Step) -> Option<Filed> {
    match written(step.opcode) {
        Written::One(_) => self::names_first(step),
        Written::Nothing
        | Written::Spill
        | Written::Memory
        | Written::Halves { .. }
        | Written::Unnamed
        | Written::Called => None,
    }
}

/// What every pass over one program is handed.
///
/// The seven passes here took `bodies`, `options` and `metrics` side by side,
/// which is one parameter list written seven times and seven chances for a
/// caller to hand one pass another's counters. Named, a pass reads what it was
/// given by name and a call that leaves something out is a field left out.
pub struct Passing<'a> {
    /// The program every pass rewrites in place.
    pub bodies: &'a mut Bodies,
    /// Which passes run, how often, and how far each reaches.
    pub options: &'a ShapeOptions,
    /// Where each pass writes down what it did.
    pub metrics: &'a mut Metrics,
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
    skip(named),
))]
pub fn elide_frames(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.elide_frames {
        return;
    }
    let mut elided = Vec::new();
    for (position, body) in bodies.bodies().iter().enumerate() {
        let window = bodies.window(body);
        let reachable = window.iter().any(|step| {
            step.live
                && (step.reads_frame()
                    || matches!(step.opcode, Opcode::EpipeRunHost)
                    || ::polyasm_format::transfer::calls(step.opcode))
        });
        if reachable {
            continue;
        }
        let Some(frames) = Some(
            window
                .iter()
                .filter(|step| {
                    step.live
                        && ::polyasm_format::frame::frame(step.opcode).is_some()
                })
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
            if ::polyasm_format::frame::frame(step.opcode).is_some() {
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
fn follow(named: &Following<'_>) -> Option<u32> {
    let &Following {
        bodies,
        target,
        limit,
    } = named;
    let mut cursor = bodies.live_within(target);
    for _ in 0..limit {
        let at = cursor?;
        let step = bodies.steps().get(at.to_usize())?;
        if step.opcode != Opcode::Jump || step.target.is_none() {
            return cursor;
        }
        let next = bodies.live_within(step.target);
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
/// where it left them. That is answered here as "not a thunk", because there
/// is nothing to reach past to.
fn thunked(named: &Thunking<'_>) -> Option<u32> {
    let &Thunking { bodies, body } = named;
    let mut live = bodies.window(body).iter().filter(|step| step.live);
    let entered = live.next()?;
    let returns = live.next()?;
    if live.next().is_some()
        || returns.opcode != Opcode::Ret
        || !::polyasm_format::transfer::calls(entered.opcode)
        || !entered.reads_target()
        || entered.call_arguments() != 0
    {
        return None;
    }
    entered.target
}

/// Answers the body a call at `target` really enters.
fn follow_call(named: &Following<'_>) -> Option<u32> {
    let &Following {
        bodies,
        target,
        limit,
    } = named;
    let mut cursor = bodies.live_within(target);
    for _ in 0..limit {
        let at = cursor?;
        let Some(body) = body_at(&BodyAt { bodies, index: at }) else {
            return cursor;
        };
        let Some(entered) = thunked(&Thunking { bodies, body }) else {
            return cursor;
        };
        let next = bodies.live_within(Some(entered));
        if next == cursor || next.is_none() {
            return cursor;
        }
        cursor = next;
    }
    cursor
}

/// Answers the body one step index begins, when it begins one.
fn body_at<'a>(named: &BodyAt<'a>) -> Option<&'a Body> {
    let &BodyAt { bodies, index } = named;
    bodies.bodies().iter().find(|body| body.first == index)
}

/// One transfer this pass walks through, and how far it may walk.
///
/// Shared by [`follow`] and [`follow_call`], which read the same three things
/// and differ only in what they walk through. `target` is where the transfer
/// lands and `limit` is a count of hops, and the two stood beside one another
/// as an `Option<u32>` and a `usize`.
#[derive(Copy, Clone, Debug)]
struct Following<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The step the transfer names, where it names one.
    target: Option<u32>,
    /// How many transfers may be walked through before the walk gives up.
    limit: usize,
}

/// One body, held against the program it belongs to.
#[derive(Copy, Clone, Debug)]
struct Thunking<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The body being read for the one call it stands in front of.
    body: &'a Body,
}

/// One step index, held against the program its body belongs to.
#[derive(Copy, Clone, Debug)]
struct BodyAt<'a> {
    /// Every body of the program, and the arenas they name.
    bodies: &'a Bodies,
    /// The step index a body may begin at.
    index: u32,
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
/// read from". Dropping one of those drops the move and leaves the caller
/// reading whatever it passes in: a `&str` comes back as the two stack
/// slots its pair stands in, and the length among them sits above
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
    skip(named),
))]
pub fn thread_jumps(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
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
        let calls = ::polyasm_format::transfer::calls(step.opcode)
            || matches!(step.opcode, Opcode::EpipeRunHost)
            || matches!(step.opcode, Opcode::RuntimeWorkRead)
            || matches!(step.opcode, Opcode::RuntimeWorkAbort)
            || matches!(step.opcode, Opcode::RuntimeWorkWake)
            || matches!(step.opcode, Opcode::RuntimeWorkWakeCurrent);
        let following = Following {
            bodies,
            target: step.target,
            limit: options.thread_limit,
        };
        let threaded = if calls {
            follow_call(&following)
        } else {
            follow(&following)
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
                .and_then(|after| bodies.live_within(Some(after)));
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
            && ::polyasm_format::transfer::calls(step.opcode)
            && step.call_arguments() == 0
            && !reads_link
        {
            let entered = body_at(&BodyAt {
                bodies,
                index: target,
            });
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
    skip(named),
))]
pub fn drop_unreachable(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.drop_unreachable {
        return;
    }
    let mut reached = Vec::new();
    reached.resize(bodies.steps().len(), false);
    let mut pending = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let Some(entry) = bodies.live_within(Some(body.first)) else {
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
            if let Some(target) = bodies.live_within(step.target)
                && range.contains(&target.to_usize())
            {
                pending.push((target, range.clone()));
            }
            let held = bodies.owning(index);
            let arms: Vec<Option<u32>> = bodies
                .table(step)
                .iter()
                .map(|arm| {
                    let flat = held.and_then(|held| {
                        steps::program_target(steps::Rebasing {
                            index: *arm,
                            window: held,
                        })
                    })?;
                    bodies.live_within(Some(flat))
                })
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
                && let Some(next) = index
                    .checked_add(1)
                    .and_then(|at| bodies.live_within(Some(at)))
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
///
/// [`::polyasm_format::transfer::inverse`]'s answer, which is the registry's
/// own: twenty-seven pairs covering all fifty-four branch rows, each pair
/// written once so a relation that held one way and not the other cannot be
/// spelled there.
///
/// This stood as fourteen opcode names, and the registry declares fifty-four
/// branch rows — so **every branch that compares against an immediate
/// answered nothing**, and [`rotate_loops`] read that nothing as "leave this
/// loop alone". Thirty-two spellings, which is seventy per cent of the
/// family, kept a guard at the top and a jump at the bottom and paid both on
/// every turn, because a list somebody wrote covered the register-against-
/// register forms and stopped.
///
/// The operands are carried across untouched, and that is the registry's
/// doing rather than this function's. The answer used to be a row *and* a
/// `swapped: bool`, because the registry spelled only `<` and `<=` between
/// two registers and said `>` by having the caller read the operands
/// backwards; a caller that took the row and dropped the flag compared the
/// guest's second source where it wrote its first. The registry now spells
/// `>` and `>=` as rows of their own, so the exchange is the row's identity
/// and no longer a thing this has to perform. There is nothing left here to
/// drop.
///
/// It answers the whole row and not an opcode beside some registers, because
/// thirty-two of the fifty-four branch rows carry their comparand in the
/// unsigned word: an inverse that handed back two fields would leave that
/// word behind, and the rotated branch would compare against whatever the
/// step it overwrote had been carrying.
fn inverted(head: &Step) -> Option<Rewritten> {
    let opcode = ::polyasm_format::transfer::inverse(head.opcode)?;
    Some(Rewritten {
        opcode,
        regs: head.regs,
        immediate: head.immediate,
        aux: head.aux,
        target_index: head.target_index,
        target_offset: head.target_offset,
        step: head.step,
    })
}

/// Rewrites every top-tested loop to test at its bottom.
///
/// A loop written as a guard at the top and a jump at the bottom pays both on
/// every turn. The same loop pays one branch a turn when the bottom carries
/// the test, and the guard at the top stops being part of a turn at all.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "rotate_loops",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn rotate_loops(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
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
            let Some(header) = bodies.live_within(jump.target) else {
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
            if !::polyasm_format::transfer::branches(head.opcode) {
                continue;
            }
            let exit = u32::try_from_usize(bottom)
                .and_then(|at| at.checked_add(1))
                .and_then(|after| bodies.live_within(Some(after)));
            if exit.is_none() || bodies.live_within(head.target) != exit {
                continue;
            }
            let Some(first) = header
                .checked_add(1)
                .and_then(|after| bodies.live_within(Some(after)))
            else {
                continue;
            };
            if first.to_usize() > bottom {
                continue;
            }
            let Some(rewritten) = inverted(head) else {
                continue;
            };
            rotations.push((bottom, rewritten, first));
        }
    }
    for (bottom, rewritten, first) in rotations {
        bodies.rewrite(&steps::Rewriting {
            index: bottom,
            into: rewritten,
        });
        let Some(step) = bodies.steps_mut().get_mut(bottom) else {
            continue;
        };
        step.target = Some(first);
        metrics.loops_rotated += 1;
        if crate::schema::schema(rewritten.opcode).compares_immediate {
            metrics.loops_rotated_against_an_immediate += 1;
        }
    }
}

/// One turn's copy, and the step whose destination can take its place.
///
/// Four indices and two registers held together rather than passed side by
/// side, because the whole of what makes the rewrite safe is the relation
/// between them: `from` is written at `defined` and read nowhere outside
/// `defined..=copy`, and `into` is read nowhere after `copy`. A tuple would
/// let a caller hand the two registers over the other way round and rename
/// the turn's counter into the register the turn had finished with.
#[derive(Copy, Clone, Debug)]
struct Carried {
    /// The step holding the copy that closes the turn.
    copy: usize,
    /// The register the copy writes, which the top of the turn reads.
    into: Register,
    /// The register the copy reads, which the middle of the turn writes.
    from: Register,
    /// The step that writes `from`.
    defined: usize,
}

/// Answers whether one step is a frame directive.
///
/// The two of them are the reason [`coalesce_carried_copies`] reached two
/// turns out of the two thousand one hundred and thirty-one the image carries
/// the shape of. The registry answers *writes registers no operand names* for
/// both — correctly, because a restore writes the bank back — and the pass
/// read that as "this body cannot be reasoned about" and left every body with
/// a frame alone. That is every body that is not a leaf, which is most of
/// them.
///
/// What the two actually do is narrower than that answer says, and it is what
/// lets them back in:
///
/// * `PushFrameSave` **writes no register at all**. It stores the bank into the
///   frame, so a rename it stands in front of cannot be seen through it.
/// * `PopFrameRestore` writes the bank back to exactly what the save read.
///   Standing before a turn it is overwritten by the turn; standing after it,
///   it restores the same entry values whether or not the turn was renamed.
///
/// Neither reading holds *inside* a turn, where a restore would put an entry
/// value back on top of the value the turn is carrying, so a candidate whose
/// definition and copy straddle either one is refused separately.
const fn frames(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::PushFrameSave | Opcode::PopFrameRestore)
}

/// Answers whether one opcode's run leaves the register file as it found it.
///
/// **The registry states it, and this asks rather than lists.** Every row
/// declaring a run declares what its `destination` run does, and
/// [`::polyasm_format::access::copies`] and
/// [`::polyasm_format::access::fills`] both write there while
/// [`::polyasm_format::access::compares`] — in the format's own words, *the
/// only counted run that answers a register* — names no destination run at
/// all. So a run that writes is a run whose whole effect is on guest memory,
/// and every register it names is an address, a count or a fill it reads.
///
/// [`writes_memory`] reads this beside the registry's single-address column,
/// and [`forward_memory`] asks that one as *memory changed somewhere this
/// pass cannot key*, which a copy of a run does. The two questions are not
/// one, and this is the run half of the memory question asked alone.
///
/// It is why the eight-byte copy of a turn no longer takes the whole body
/// with it. `MemoryCopy8` is the row a fixed eight-byte copy lowers to, it
/// stands inside the turn of `copy-8-1000-x`, and a body holding one was
/// abandoned before any candidate of it was looked at.
fn runs_over_memory(opcode: Opcode) -> bool {
    ::polyasm_format::access::run(opcode)
        .is_some_and(|shape| shape.destination == Some(Direction::Write))
}

/// Answers whether one step names `register` in a slot of the integer file.
///
/// The file is read off the registry beside each slot, for the reason
/// [`Filed`] states: the same number names one register in the integer file
/// and something else entirely in the floating-point or vector one, so a
/// search that compared numbers alone would find a float operand and rename
/// it.
fn names_integer(step: &Step, register: Register) -> bool {
    let banks = step.opcode.banks();
    banks
        .slots()
        .iter()
        .zip(step.regs.iter())
        .any(|(bank, named)| {
            matches!(bank, Some(Bank::Integer)) && *named == Some(register)
        })
}

/// Answers the integer register one step writes, where it writes exactly one.
///
/// A float destination answers nothing rather than the number it carries. The
/// two files are separate, so a step writing `F7` leaves `X7` alone, and a
/// search for the definitions of an integer register that counted it would
/// find two definitions where there is one and refuse a rewrite that is safe.
fn writes_integer(step: &Step) -> Option<Register> {
    self::names_written(step)
        .filter(|filed| matches!(filed.bank, Bank::Integer))
        .map(|filed| filed.register)
}

/// Answers the cell one step leaves its value in, where it leaves exactly one.
///
/// [`names_written`] restated as the type the trait carries. The bank travels
/// with the number for the reason [`Forwarded`] states and [`Filed`] states
/// again: the same number names one cell of the integer file and a different
/// one of the floating file, and a permission that named the number alone
/// would answer *equal* across the two and hand a machine an integer host
/// register where the guest asked for a float.
///
/// A row that writes a pair of registers, and a call, answer nothing rather
/// than a guess. Each of them leaves values in cells no single operand of
/// theirs names — the upper half of a wide product, and whatever the calling
/// convention lets a callee destroy — and a permission built on a guess about
/// one of those is a load out of a register somebody else's code has since
/// written.
///
/// The vector file is refused here and not left to the machine. A forwarded
/// cell is a value a host register already holds, and a vector value is wider
/// than one — the same reason [`vector_access`] stands apart from [`access`]
/// rather than inside it. A machine handed this bank would be told one
/// register holds what several of its own do, and the one that takes the
/// permission today happens to read the file for everything but integers,
/// which is a machine's choice and not a guarantee this may lean on.
///
/// # The frame rows, which are the one arm that stopped being a guess
///
/// A frame row names no register operand — three carry nothing, two a halved
/// word and one a whole extent — so a walk seeding itself from what a step
/// *names* put no seed down for any of them, and every living frame row of a
/// real guest moved the one cell all six write while this answered nothing.
/// [`::polyasm_format::frame::frames_cell`] is that cell, stated by the
/// format and derived from its own [`::polyasm_format::frame::frame`], so a
/// seventh frame row is answered here the day it lands and no register number
/// is spelled in this crate.
///
/// **It is asked here and not at [`names_written`]**, and the difference is
/// not a matter of taste. [`names_written`] is what [`overwrites_integer`]
/// and [`spare`] read: the first would take a named write as *the old value
/// is gone* at a row that reads the cell to adjust it, and the second would
/// take it as *this step exists only to write that register* and drop a frame
/// close whose cell nothing reads afterwards — a body left running on its
/// caller's frame. Both of those read [`names_written`] and neither reads
/// this, so the statement lands where the seed is taken and nowhere else.
///
/// A row that also moves the callee-saved bank answers nothing, because such
/// a row leaves values in every register of that bank and this says *exactly
/// one*. Which registers those are is the format's own crossing through
/// [`crate::walk::framed`], and a save or a restore that preserves nothing is
/// answered like the other four.
pub fn writes_cell(step: &Step) -> Option<Forwarded> {
    if let Some(register) = ::polyasm_format::frame::frames_cell(step.opcode) {
        let Ok(Some(moves)) = crate::walk::framed(step) else {
            return None;
        };
        if moves.framed.preserved != SAVES_NOTHING {
            return None;
        }
        return Some(Forwarded {
            bank: Bank::Integer,
            register,
        });
    }
    match self::names_written(step) {
        Some(Filed {
            bank: Bank::Vector, ..
        })
        | None => None,
        Some(Filed { bank, register }) => Some(Forwarded { bank, register }),
    }
}

/// Answers whether one step leaves the whole register file as it found it.
///
/// This is a question of its own and not `writes_cell(step).is_none()`. That
/// reading would answer *the file stood still* for a call, for a wide
/// multiply and for a frame directive alike — three rows that write cells
/// [`writes_cell`] declines to name and one that writes none at all — so a
/// reader asking whether the file stood still would take a refusal to name
/// for a promise.
///
/// [`::polyasm_format::written::writes_a_register`] is the one-bit reading of
/// the registry's own answer, and it is derived from
/// [`::polyasm_format::written::written`] rather than listed beside it, so
/// this cannot come apart from what [`names_written`] reads.
///
/// **A row that writes only guest memory answers `true` here**, and that is
/// the register-file half asked alone. A store, a counted copy and a counted
/// fill each change bytes at addresses no cell of this pass need hold, and
/// every register they name is an address, a count or a value they **read**.
/// It is what keeps `MemoryCopy8` from cutting every run of a body it stands
/// in. The memory half of the same row is [`writes_memory`], and
/// [`forward_memory`] is where it is asked.
///
/// A counted compare answers `false`: the registry gives it no destination
/// run and one register slot for its verdict, which is a write of the file.
pub fn writes_no_cell(step: &Step) -> bool {
    !writes_a_register(step.opcode)
}

/// Answers whether one step reads `cell` out of the register file.
///
/// The destination slot is skipped and the rest are read, because slot zero
/// is the value at every layout that writes one and a step naming its own
/// destination there is writing that cell and not reading it. A row that
/// reads what it writes names the register a second time in a later slot —
/// `add x1, x1, x2` is `[dst lhs rhs]` and `x1` stands in slot one — so
/// skipping slot zero loses no read that a row actually performs.
///
/// Where the step names no destination, every slot is a read. A store is the
/// case that matters: its first slot is the value it reads, the registry
/// answers *this row writes memory* for it, and a rule that skipped slot zero
/// unconditionally would never forward a value into the store that consumes
/// it. A row that writes a pair, a frame directive and a call are read the
/// same way, and reading a destination as though it were also a source
/// refuses a rewrite that was safe rather than permitting one that is not.
///
/// The bank is compared beside the number at every slot, for the reason
/// [`names_integer`] compares it: a search over numbers alone finds a float
/// operand where an integer cell was named.
pub fn reads_cell(step: &Step, cell: Forwarded) -> bool {
    let skip = usize::from(self::names_written(step).is_some());
    step.opcode
        .banks()
        .slots()
        .iter()
        .zip(step.regs.iter())
        .skip(skip)
        .any(|(bank, named)| {
            *bank == Some(cell.bank) && *named == Some(cell.register)
        })
}

/// Rewrites a turn that carries its value through two registers to use one.
///
/// A turn that computes into one register and copies into another at its
/// bottom reads the copy back at its top. The register file is memory, so
/// those are a store and a load through the same address, and the load cannot
/// begin until the store has been forwarded to it. The turn then holds two
/// such waits in series — one for the value it computed and one for the copy
/// — where a turn keeping the value in one register holds one.
///
/// **The rewrite is a rename and not a deletion.** Dropping the copy alone
/// would leave the top of the turn reading a register nothing writes. So
/// every naming of `from` between its definition and the copy becomes `into`,
/// and the copy — now naming one register twice — goes.
///
/// # What is asked before a body is touched
///
/// A body that lands through a jump table is left alone entirely, because the
/// arms live in the table arena and not in [`Step::target`] and a walk that
/// reads targets alone cannot see where such a body lands.
///
/// A step whose write this pass cannot name — every call and every atomic —
/// refuses **the turns it stands in or behind**, and not the body. It reaches
/// registers that no operand of it names, so a rename it could see would move
/// a value out from under it; but the rename only ever touches
/// `defined..=copy`, and every position of that range is at or after the
/// turn's header. A step standing strictly before the header runs before the
/// turn ever does and reads the two registers exactly as it read them before
/// — unless something at or after the header reaches back over it, which is
/// asked separately and is the one way the prefix can run again.
///
/// That distinction is what a whole cold panic arm costs when it is not
/// drawn: `copy-8-1000-x` calls `panic_const_async_fn_resumed` on an arm its
/// guest never takes, that call stands before the loop, and counting it
/// against the body left the loop carrying its counter through two cells for
/// all thousand iterations.
///
/// A frame directive and a run that writes memory are named apart again, and
/// the registry is what parts them now rather than two conditions written
/// here. A run that writes declares its destination run and changes guest
/// memory there, and a rename of one register cell into another says nothing
/// about memory; a frame directive writes the one cell
/// [`::polyasm_format::frame::frames_cell`] names and no operand of it. So
/// the step this refuses a turn over is the step that writes **registers**
/// this pass cannot enumerate — a wide result's pair and a call's clobber
/// set — and those are two arms of the format's own answer, not a list.
/// [`frames`] is still asked where a save or a restore straddles a candidate,
/// which is the reading below and not this one.
///
/// Then, for one copy:
///
/// * the step after it is an unconditional jump back to at or before the
///   definition, which is what makes this a turn rather than a straight run;
/// * exactly one live step of the body writes `from`, it sits inside the turn,
///   and it names `from` in its destination alone;
/// * nothing outside `defined..=copy` names `from`, so the rename cannot be
///   seen from outside the turn;
/// * nothing after the copy names `into`, so what the turn leaves in `into` is
///   read by nothing;
/// * nothing strictly between the definition and the copy names `into`, because
///   after the rename `into` carries the new value there and the turn as
///   written carries the old one;
/// * nothing between the definition and the copy is landed on, so the turn
///   cannot be entered at a point where the two registers disagree;
/// * and nothing in the turn transfers to before the definition.
///
/// One copy per body per sweep, because a rename invalidates the reads the
/// remaining candidates of that body were proved against.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "coalesce_carried_copies",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn coalesce_carried_copies(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.coalesce_carried_copies {
        return;
    }
    bodies.mark_landings();
    let mut carried: Vec<Carried> = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let tabled = bodies
            .window(body)
            .iter()
            .any(|step| step.live && step.opcode == Opcode::BrTable32);
        if tabled {
            #[cfg(feature = "tracing")]
            ::tracing::debug!(
                record = body.record,
                "carried copy refused: the body lands through a table this \
                 pass cannot read",
            );
            continue;
        }
        let unnameable = bodies
            .window(body)
            .iter()
            .enumerate()
            .filter(|(_, step)| {
                step.live
                    && matches!(
                        written(step.opcode),
                        Written::Halves { .. } | Written::Called
                    )
            })
            .map(|(at, _)| at)
            .next_back()
            .and_then(|at| range.start.checked_add(at));
        for copy in range.clone() {
            let Some(step) = bodies.steps().get(copy) else {
                continue;
            };
            if !step.live || step.opcode != Opcode::Xmov {
                continue;
            }
            let (Some(into), Some(from)) = (step.regs[0], step.regs[1]) else {
                continue;
            };
            if into == from {
                continue;
            }
            let Some(closing) = u32::try_from_usize(copy)
                .and_then(|at| at.checked_add(1))
                .and_then(|after| bodies.live_within(Some(after)))
                .and_then(|at| bodies.steps().get(at.to_usize()))
            else {
                continue;
            };
            if closing.opcode != Opcode::Jump {
                continue;
            }
            let Some(header) = closing.target.map(ShortPrimitive::to_usize)
            else {
                continue;
            };
            if header > copy || !range.contains(&header) {
                continue;
            }
            if let Some(at) = unnameable {
                if at >= header {
                    #[cfg(feature = "tracing")]
                    ::tracing::debug!(
                        record = body.record,
                        at,
                        header,
                        "carried copy refused: a step whose write this pass \
                         cannot name stands inside the turn",
                    );
                    continue;
                }
                let re_entered = range.clone().any(|at| {
                    let Some(other) = bodies.steps().get(at) else {
                        return false;
                    };
                    other.live
                        && at >= header
                        && other.target.is_some_and(|to| to.to_usize() < header)
                });
                if re_entered {
                    #[cfg(feature = "tracing")]
                    ::tracing::debug!(
                        record = body.record,
                        header,
                        "carried copy refused: the turn reaches back over \
                         the step whose write this pass cannot name",
                    );
                    continue;
                }
            }
            let mut defined = None;
            let mut again = false;
            for at in range.clone() {
                let Some(other) = bodies.steps().get(at) else {
                    continue;
                };
                if at == copy
                    || !other.live
                    || writes_integer(other) != Some(from)
                {
                    continue;
                }
                again = again || defined.is_some();
                defined = Some(at);
            }
            let Some(defined) = defined.filter(|_| !again) else {
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
                    record = body.record,
                    again,
                    within = range
                        .clone()
                        .filter(|at| {
                            let Some(other) = bodies.steps().get(*at) else {
                                return false;
                            };
                            other.live
                                && *at != copy
                                && *at >= header
                                && *at <= copy
                                && writes_integer(other) == Some(from)
                        })
                        .count(),
                    "carried copy refused: the source is written by other \
                     than one live step",
                );
                continue;
            };
            if defined < header || defined >= copy {
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
                    record = body.record,
                    "carried copy refused: the definition stands outside \
                     the turn",
                );
                continue;
            }
            let Some(seed) = bodies.steps().get(defined) else {
                continue;
            };
            let banks = seed.opcode.banks();
            let seeds_elsewhere =
                banks.slots().iter().zip(seed.regs.iter()).skip(1).any(
                    |(bank, named)| {
                        matches!(bank, Some(Bank::Integer))
                            && *named == Some(from)
                    },
                );
            if seeds_elsewhere {
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
                    record = body.record,
                    "carried copy refused: the definition reads the register \
                     it writes",
                );
                continue;
            }
            let escapes = range.clone().find(|at| {
                let Some(other) = bodies.steps().get(*at) else {
                    return false;
                };
                let inside = *at >= defined && *at <= copy;
                other.live && !inside && names_integer(other, from)
            });
            let survives = range.clone().find(|at| {
                let Some(other) = bodies.steps().get(*at) else {
                    return false;
                };
                other.live && *at > copy && names_integer(other, into)
            });
            let shadowed = range.clone().find(|at| {
                let Some(other) = bodies.steps().get(*at) else {
                    return false;
                };
                let between = *at > defined && *at < copy;
                other.live && between && names_integer(other, into)
            });
            let entered = range.clone().find(|at| {
                let Some(other) = bodies.steps().get(*at) else {
                    return false;
                };
                other.live && *at > defined && *at <= copy && other.landed
            });
            let leaves = range.clone().find(|at| {
                let Some(other) = bodies.steps().get(*at) else {
                    return false;
                };
                let inside = *at >= defined && *at <= copy;
                other.live
                    && inside
                    && (frames(other.opcode)
                        || other
                            .target
                            .is_some_and(|to| to.to_usize() < defined))
            });
            let confined = escapes.is_none()
                && survives.is_none()
                && shadowed.is_none()
                && entered.is_none()
                && leaves.is_none();
            if !confined {
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
                    record = body.record,
                    escapes,
                    survives,
                    shadowed,
                    entered,
                    leaves,
                    "carried copy refused: the turn is not confined",
                );
                continue;
            }
            carried.push(Carried {
                copy,
                into,
                from,
                defined,
            });
            break;
        }
    }
    for found in carried {
        let Carried {
            copy,
            into,
            from,
            defined,
        } = found;
        for at in defined..=copy {
            let Some(step) = bodies.steps().get(at) else {
                continue;
            };
            if !step.live {
                continue;
            }
            let opcode = step.opcode;
            let was = step.regs;
            let immediate = step.immediate;
            let aux = step.aux;
            let target_index = step.target_index;
            let target_offset = step.target_offset;
            let stepped = step.step;
            let banks = opcode.banks();
            let mut regs = was;
            for (slot, named) in regs.iter_mut().enumerate() {
                let integer = matches!(
                    banks.slots().get(slot),
                    Some(Some(Bank::Integer))
                );
                if integer && *named == Some(from) {
                    *named = Some(into);
                }
            }
            if regs == was {
                continue;
            }
            bodies.rewrite(&steps::Rewriting {
                index: at,
                into: Rewritten {
                    opcode,
                    regs,
                    immediate,
                    aux,
                    target_index,
                    target_offset,
                    step: stepped,
                },
            });
        }
        let Some(step) = bodies.steps_mut().get_mut(copy) else {
            continue;
        };
        step.live = false;
        metrics.carried_copies_coalesced += 1;
    }
}

/// One straight copy, and the step whose destination can take its place.
///
/// Three indices and registers held together rather than passed side by side,
/// for the reason [`Carried`] states: `defined` is the step *immediately*
/// before `copy`, it writes `from` and nothing else, and `into` is what the
/// copy leaves. Handed over as a tuple, a caller could name the copy's source
/// where its destination goes and rename a value into the register it was
/// read out of.
#[derive(Copy, Clone, Debug)]
struct Adjacent {
    /// The step holding the copy.
    copy: usize,
    /// The register the copy writes.
    into: Register,
    /// The register the copy reads, which `defined` writes.
    from: Register,
    /// The live step directly before the copy.
    defined: usize,
}

/// Answers whether one register is where a call places an argument.
///
/// Asked of [`::polyasm_format::consts::INTEGER_ARGUMENT_REGISTERS`] and the
/// register file's own order rather than compared against a number, because
/// which registers carry arguments is the format's statement and restating it
/// here is a second place for it to be wrong.
///
/// **It is what keeps this pass away from the two registers a body does not
/// own.** A call reaches its arguments through no operand any step names, so
/// a search that reads operands alone cannot see that reach; and a body
/// answers through the same low registers, so a copy whose source is one of
/// them may be the answer itself. Dropping the write to such a register is
/// invisible to every check below and visible to the caller. Every register
/// above them is either volatile across a call or named by the frame save
/// word, and a body that dropped a write to one of those changed nothing any
/// other body can read.
fn argued(register: Register) -> bool {
    Register::EVERY
        .iter()
        .take(::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS)
        .any(|named| *named == register)
}

/// Every register a body's caller can read without a step of the body naming
/// it, as the mask the liveness walk adds where that reach happens.
///
/// The same statement [`argued`] reads, gathered instead of asked one
/// register at a time, because the walk wants all of them at once and a
/// second list here would be the format's number written twice.
///
/// **This is what lets a walk answer about an argument register at all.**
/// Refusing those registers outright is the other way to be safe about them,
/// and it costs every one of the low registers a frontend hands out as
/// working storage: the reach a call has and the reach a return has are two
/// places, and naming those two places is narrower than refusing a register
/// everywhere it stands.
fn abi() -> u32 {
    Register::EVERY
        .iter()
        .take(::polyasm_format::executable::INTEGER_ARGUMENT_REGISTERS)
        .filter_map(|named| self::bit(*named))
        .fold(0_u32, |gathered, bit| gathered | bit)
}

/// Answers the integer register one step leaves a new value in without
/// reading the old one.
///
/// [`writes_integer`] answers what the step writes, which is not the same
/// question. A read-modify-write access names its register in slot zero and
/// reads it there as well, so a walk that read slot zero as a destination
/// alone would say such a step ends the register's life where it extends it.
///
/// `SteppedTarget` is the second such row and the one with no access to be
/// asked about: it adds its step **into** `lhs` and branches on the sum, so
/// `lhs` is read and written by the one step. The registry answers *writes
/// `lhs`* for it, correctly, and a walk that read that answer as "the old
/// value is gone" would end a counter's life at the very step that carries it
/// round.
///
/// An atomic is not generally a third such row, though its access reads and
/// writes the same bytes. What it reads and writes is **memory**: its first
/// slot is the register the old value lands in and its operand stands in a
/// later slot, so the register it names first is written and not read.
/// Compare-and-swap is the one exception: the expected value rides in that
/// first slot before the observed value replaces it, because three register
/// slots carry its address, expected value, replacement and answer. Treating
/// that slot as a fresh destination drops the definition of the expected
/// value before either the interpreter or a machine can compare it.
fn overwrites_integer(step: &Step) -> Option<Register> {
    let modified =
        matches!(
            AtomicOperation::from_opcode(step.opcode),
            Some(AtomicOperation::CompareAndSwap)
        ) || matches!(
            self::access(step.opcode).map(|shape| shape.direction),
            Some(Direction::ReadModifyWrite)
        ) || ::polyasm_format::transfer::steps_and_branches(step.opcode);
    match modified {
        true => None,
        false => self::writes_integer(step),
    }
}

/// Answers the bit one integer register holds in a set of them.
///
/// The register's place in [`Register::EVERY`] and not its number. A file
/// wider than a word has registers no word can hold a bit for, and those
/// answer nothing rather than folding onto a bit some other register already
/// owns — which is the one way a set of registers can be wrong without being
/// empty.
fn bit(register: Register) -> Option<u32> {
    let at = Register::EVERY
        .iter()
        .position(|named| *named == register)?;
    u32::try_from(at).ok().and_then(|at| 1_u32.checked_shl(at))
}

/// The integer registers one step reads, and the one it ends the life of.
///
/// Two sets and not one, because a step that names a register can be reading
/// it or replacing it and the walk that reads this has to tell them apart at
/// every step of every body.
#[derive(Copy, Clone, Debug, Default)]
struct Touched {
    /// The registers the step reads.
    reads: u32,
    /// The registers the step leaves a new value in without reading the old
    /// one.
    ///
    /// One bit for every step that names its destination in a slot, and
    /// fifteen for the one row that names none: a frame restore loads the
    /// whole preserved bank back out of its window, so every register of the
    /// bank ends its life there and nothing written into one between the save
    /// and the restore can be read after it.
    kills: u32,
}

/// What one frame row reads and what it ends, neither of which any operand of
/// it names.
///
/// `PushFrameSave` stores the bank its word promises and `PopFrameRestore`
/// loads it back, and no slot of either row names a single one of those
/// registers — [`Opcode::banks`] answers an empty list for both. A walk
/// deriving register traffic from the operand schema alone therefore reads a
/// save as touching nothing, and a definition standing before it as never
/// read again; the marker a body seats in the bank and the frame that
/// promises to carry it are then both dropped, and the register comes back
/// holding what it never got.
///
/// The bank arrives as a word whose bit zero names the bank's first register
/// and not `R0`, so the row is read through [`crate::walk::framed`] — the one
/// reading of a frame row this crate has — and the word is crossed to the
/// register file through [`crate::walk::Framed::banked`], which is the
/// format's own single crossing and not a walk written again here. The bits
/// below are then this pass's own: [`bit`] answers a register's place in
/// [`Register::EVERY`], a third meaning again for the same thirty-two bits.
///
/// A row whose word this cannot read answers nothing rather than guessing,
/// and nothing is the safe answer on both sides: an unread save under-states
/// reads, and the definition it would have kept is dropped only where the
/// walk over-stated them, while an unread restore under-states kills and
/// keeps every definition alive across it. Such a row is a malformed program
/// [`crate::walk::framed`] refuses before anything is written.
fn preserved(step: &Step) -> Touched {
    let Ok(Some(moves)) = crate::walk::framed(step) else {
        return Touched::default();
    };
    let Some(preserving) = moves.framed.banked() else {
        return Touched::default();
    };
    let bank = Register::EVERY
        .iter()
        .filter(|named| preserving.contains(**named))
        .filter_map(|named| self::bit(*named))
        .fold(0_u32, |gathered, bit| gathered | bit);
    match moves.direction {
        Frame::Reserve => Touched {
            reads: bank,
            kills: 0,
        },
        Frame::Release => Touched {
            reads: 0,
            kills: bank,
        },
    }
}

/// Answers what one step reads and what it ends.
///
/// Every slot the schema names is a read but a destination the step does not
/// also read. A step whose write this pass cannot name therefore reads every
/// register it names and ends none, which is what keeps a counted run or an
/// atomic from reading as a step that ends a value's life.
///
/// A call reads what no operand of it names. Its arguments arrive in the
/// registers [`abi`] gathers, and no slot of the call row names one of them,
/// so a walk reading operands alone would answer that a value placed in an
/// argument register and then called upon is dead at the very step that
/// reads it. The mask is added here rather than guarded against elsewhere,
/// so the one place a call's reach is stated is the place the walk asks.
fn touched(step: &Step) -> Touched {
    let overwritten = self::overwrites_integer(step);
    let banks = step.opcode.banks();
    let reached = match ::polyasm_format::transfer::calls(step.opcode) {
        true => self::abi(),
        false => 0_u32,
    };
    let framing = self::preserved(step);
    let mut reads = reached | framing.reads;
    for (slot, (bank, named)) in
        banks.slots().iter().zip(step.regs.iter()).enumerate()
    {
        let (Some(Bank::Integer), Some(register)) = (bank, *named) else {
            continue;
        };
        let Some(bit) = self::bit(register) else {
            continue;
        };
        if slot == 0 && overwritten == Some(register) {
            continue;
        }
        reads |= bit;
    }
    Touched {
        reads,
        kills: overwritten.and_then(self::bit).unwrap_or_default()
            | framing.kills,
    }
}

/// What one body's liveness walk answered.
///
/// The two edge tables are kept beside the answer rather than recomputed,
/// because the walk reads them once per step per round and a reader that
/// asked the arena for the next live step at each of them turned a pass over
/// a body into a search per step per round per candidate. It was that, and a
/// guest of five thousand records did not finish compiling.
struct Walked {
    /// The registers live where each step of the body begins.
    live: Vec<u32>,
    /// The live step each step falls into, where it has one.
    behind: Vec<Option<usize>>,
    /// The live step each step transfers to, where it names one.
    taken: Vec<Option<usize>>,
    /// The body's first step, which the two tables are indexed from.
    first: usize,
    /// The registers a caller reads where the body ends.
    ///
    /// Held rather than asked, because [`Walked::after`] is read once per
    /// step per round and gathering the mask there turned a fold over the
    /// argument registers into the innermost thing the walk does.
    leaving: u32,
}

impl Walked {
    /// Answers the registers live once the body has run one step.
    ///
    /// A step reaching neither a step behind it nor a landing is where the
    /// body ends, and what a caller reads there is the second reach no
    /// operand names. [`abi`] answers it, so an argument register carrying a
    /// value out of the body is live at the exit and a walk may be asked
    /// about that register instead of refusing it wherever it stands.
    ///
    /// The mask is added wherever a step has no live step behind it inside
    /// the body, and not only where it has no landing either. A body whose
    /// last step is a branch leaves through the edge that is *not* taken, and
    /// that edge names no step here; asking for both to be absent would
    /// answer nothing live on the one path out of such a body. The price is
    /// that a jump carries the mask it does not need, and the price is small:
    /// a step that overwrites one of those registers clears it again for
    /// everything above, so what the mask actually protects is the last
    /// writer of each of them and not the run in front of it.
    ///
    /// # Where a body ends is not where its steps run out
    ///
    /// "No live step behind it" is an index-order reading, and a return is
    /// the step that breaks it: a body with an early answer carries a `Ret`
    /// with more of its own steps written after it, so the index-order
    /// reading gave that return the *next block's* live-in as its live-out
    /// and withheld the caller's mask, because a step did stand behind it.
    /// The answer registers were then dead at every early return of every
    /// body that has one, and the last write of the answer before such a
    /// return — the `+8` a chunk becomes its memory by — was a definition
    /// nothing read.
    ///
    /// [`leaves`] is what says a step ends the body, and [`walked`] clears
    /// the step behind it for exactly the steps it names, the way it already
    /// clears it for a jump.
    fn after(&self, at: usize) -> Option<u32> {
        let slot = at.checked_sub(self.first)?;
        let behind = *self.behind.get(slot)?;
        let taken = *self.taken.get(slot)?;
        let ends = behind.is_none();
        let leaving = match ends {
            true => self.leaving,
            false => 0_u32,
        };
        let fallen = self.reading(behind)?;
        let jumped = self.reading(taken)?;
        Some(fallen | jumped | leaving)
    }

    /// Answers the registers live where one step begins, and none where the
    /// body reaches nothing.
    fn reading(&self, at: Option<usize>) -> Option<u32> {
        let Some(at) = at else {
            return Some(0);
        };
        self.live.get(at.checked_sub(self.first)?).copied()
    }
}

/// Answers whether one step ends the body it stands in.
///
/// Two rows and no third. A return hands control to the caller and a trap
/// stops the program; neither reaches the step written after it, and neither
/// is a transfer, so [`Step::transfers`] answers `false` for both and a walk
/// reading that alone gives each of them the step behind it in index order as
/// its one successor.
///
/// **That reading is what dropped a live definition.** A body with an early
/// answer carries a return with its remaining blocks written after it, and
/// the return then inherited the live-in of a block it never reaches while
/// [`Walked::after`] withheld the caller's mask, because a step stood behind
/// it. Every answer register was dead at that return, and the write that put
/// the answer there was a definition nothing read.
///
/// The two are named here and not asked of `polyasm-format`, because the
/// registry has no reading of "this row ends a body": `transfer::reach`
/// answers where a row takes a landing on its operands and `transfer::calls`
/// answers what enters another body, and a return takes no landing and enters
/// nothing. [`crate::walk`] names the same two rows in the same way, so this
/// is the crate's one reading written where the walk reads it.
fn leaves(step: &Step) -> bool {
    matches!(step.opcode, Opcode::Ret | Opcode::Trap)
}

/// Walks one body backwards and answers which registers are live where.
///
/// A walk over the body's own transfers and not a scan in index order. A turn
/// whose back edge carries a read *above* the step being asked about is
/// exactly the case an index-order scan calls dead and the machine calls
/// live, and it is the case that decides whether dropping a write is safe.
///
/// **It answers nothing for everything it cannot see.** A jump table's arms
/// live outside [`Step::target`]; a transfer whose target the decoder did not
/// resolve names no step; a target landing outside the body is a path out of
/// the walk. Each of those refuses the whole body rather than resting on a
/// walk that stopped early, and a walk that has not settled within
/// [`LIVENESS_ROUNDS`] refuses for the same reason: the answer grows from
/// empty, so an unsettled walk under-states liveness, and under-stated
/// liveness is the one direction that drops a value something still reads.
///
/// A call reads what no operand of it names, and so does the body's exit.
/// Both reaches are stated inside the walk rather than guarded around it:
/// [`touched`] gives a call the whole of [`abi`] as reads, and [`Walked`]
/// gives the step reaching nothing the same mask as its live-out. Refusing
/// every argument register instead was the other way to be safe, and it cost
/// every low register a frontend hands out as working storage — which is
/// where the copies a shaping pass exists to remove actually stand.
///
/// Which steps reach elsewhere is [`Step::transfers`]'s answer and not
/// [`::polyasm_format::transfer::branches`]'s. The two differ by exactly the
/// stepped branch, which carries an addition beside its landing and so is not
/// one of the four layouts that function names; asked the narrow way, that
/// row's taken edge is a path this walk never follows, and a path not
/// followed is liveness under-stated. A jump goes to its target and nowhere
/// else, a call comes back, a table reaches arms this cannot see and refuses
/// the body, a return and a trap reach nothing at all — which is [`leaves`]'s
/// answer and not [`Step::transfers`]'s — and everything else reaches the
/// step behind it. A step with nothing behind it inside its own body reaches
/// nothing — a body's steps end where the body does, and what a caller reads
/// once it has ended is [`argued`]'s question and already answered.
fn walked(bodies: &Bodies, body: &Body) -> Option<Walked> {
    let range = Bodies::range(body);
    let width = range.end.checked_sub(range.start)?;
    let mut behind: Vec<Option<usize>> = alloc::vec![None; width];
    let mut taken: Vec<Option<usize>> = alloc::vec![None; width];
    let mut touching: Vec<Touched> = alloc::vec![Touched::default(); width];
    let mut seen: Option<usize> = None;
    for at in range.clone().rev() {
        let step = bodies.steps().get(at)?;
        let slot = at.checked_sub(range.start)?;
        *behind.get_mut(slot)? = seen;
        *touching.get_mut(slot)? = self::touched(step);
        if step.live {
            seen = Some(at);
        }
    }
    for at in range.clone() {
        let step = bodies.steps().get(at)?;
        let slot = at.checked_sub(range.start)?;
        if !step.live {
            continue;
        }
        if step.opcode == Opcode::BrTable32 {
            return None;
        }
        if self::leaves(step) {
            *behind.get_mut(slot)? = None;
            continue;
        }
        let jumps = step.opcode == Opcode::Jump;
        let calls = ::polyasm_format::transfer::calls(step.opcode)
            || matches!(step.opcode, Opcode::EpipeRunHost)
            || matches!(step.opcode, Opcode::RuntimeWorkRead)
            || matches!(step.opcode, Opcode::RuntimeWorkAbort)
            || matches!(step.opcode, Opcode::RuntimeWorkWake)
            || matches!(step.opcode, Opcode::RuntimeWorkWakeCurrent);
        if !step.transfers()
            || calls
            || ::polyasm_format::packet::effects(step.opcode).is_some()
            || ::polyasm_format::spill::effect(step.opcode).is_some()
        {
            continue;
        }
        let landing = step.target.map(ShortPrimitive::to_usize)?;
        let landing = bodies
            .live_within(u32::try_from_usize(landing))
            .map(ShortPrimitive::to_usize);
        let landing = landing.filter(|at| range.contains(at));
        *taken.get_mut(slot)? = Some(landing?);
        if jumps {
            *behind.get_mut(slot)? = None;
        }
    }
    let mut walk = Walked {
        live: alloc::vec![0_u32; width],
        behind,
        taken,
        first: range.start,
        leaving: self::abi(),
    };
    for _ in 0..LIVENESS_ROUNDS {
        let mut moved = false;
        for at in range.clone().rev() {
            let step = bodies.steps().get(at)?;
            if !step.live {
                continue;
            }
            let slot = at.checked_sub(range.start)?;
            let onward = walk.after(at)?;
            let Touched { reads, kills } = *touching.get(slot)?;
            let now = reads | (onward & !kills);
            let held = walk.live.get_mut(slot)?;
            moved = moved || (now | *held) != *held;
            *held |= now;
        }
        if !moved {
            return Some(walk);
        }
    }
    None
}

/// Rewrites a value computed into one register and copied straight into
/// another to be computed into the second.
///
/// The register file is memory. A step that writes `from` is a store, and the
/// copy behind it is a load of that store followed by a store to `into` — so
/// two steps that say "put this in `into`" cost four memory operations and a
/// store-to-load wait between them. Written into `into` directly, they cost
/// two and wait for nothing.
///
/// It is not [`coalesce_carried_copies`]. That one closes a *turn*: it needs
/// a back edge, it renames every naming of the register between the
/// definition and the copy, and it refuses a body holding any step whose
/// write it cannot name — which is every body that calls anything, and the
/// bodies that call are where the allocation scenarios spend their time. This
/// one reads two adjacent steps, rewrites one destination slot, and needs
/// nothing about the shape they sit in.
///
/// # What is asked before a body is touched
///
/// For one copy:
///
/// * the copy is a plain move between two different integer registers;
/// * nothing lands on the copy, so it cannot be reached on a path that never
///   ran the step before it;
/// * the copy's source is not a register a call places an argument in or a body
///   answers through, which [`argued`] states and this pass never restates;
/// * the live step directly before the copy writes exactly that source and
///   writes nothing else this pass cannot name, which rules out every call,
///   every frame directive, every counted run and every atomic;
/// * and the source is dead once the copy has run, which [`escapes`] answers by
///   walking the body's own transfers backwards.
///
/// **The last one is the whole of it, and a scan in index order is not it.**
/// A frontend hands the same working register to every value it needs one
/// for, so a register named nowhere else in a body is a register no real
/// program has: asked that way this pass rewrites nothing and reports a zero
/// that reads like a program with nothing in it. Asked as liveness, the
/// question is about the one value, and the back edge that carries a read
/// above the copy is seen rather than walked past.
///
/// Accepted copies of one body are kept apart by index: a copy whose
/// definition is the copy a previous rewrite has already dropped would be
/// proved against a step that is no longer there.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "coalesce_defined_copies",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn coalesce_defined_copies(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.coalesce_defined_copies {
        return;
    }
    bodies.mark_landings();
    let mut found: Vec<Adjacent> = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let carries = bodies.window(body).iter().any(|step| {
            step.live && step.opcode == Opcode::Xmov && !step.landed
        });
        if !carries {
            continue;
        }
        let Some(walk) = self::walked(bodies, body) else {
            continue;
        };
        let mut settled: Option<usize> = None;
        let mut defined: Option<usize> = None;
        for copy in range.clone() {
            let Some(step) = bodies.steps().get(copy) else {
                continue;
            };
            if !step.live {
                continue;
            }
            let seeded = defined;
            defined = Some(copy);
            if step.opcode != Opcode::Xmov || step.landed {
                continue;
            }
            let (Some(into), Some(from)) = (step.regs[0], step.regs[1]) else {
                continue;
            };
            if into == from || self::argued(from) {
                continue;
            }
            let Some(seeded) = seeded else {
                continue;
            };
            if settled.is_some_and(|last| seeded <= last) {
                continue;
            }
            let Some(seed) = bodies.steps().get(seeded) else {
                continue;
            };
            if self::writes_integer(seed) != Some(from) {
                continue;
            }
            let Some(bit) = self::bit(from) else {
                continue;
            };
            let Some(onward) = walk.after(copy) else {
                continue;
            };
            if onward & bit != 0 {
                continue;
            }
            settled = Some(copy);
            found.push(Adjacent {
                copy,
                into,
                from,
                defined: seeded,
            });
        }
    }
    for one in found {
        let Adjacent {
            copy,
            into,
            from,
            defined,
        } = one;
        let Some(step) = bodies.steps().get(defined) else {
            continue;
        };
        if !step.live || self::writes_integer(step) != Some(from) {
            continue;
        }
        let opcode = step.opcode;
        let immediate = step.immediate;
        let aux = step.aux;
        let target_index = step.target_index;
        let target_offset = step.target_offset;
        let stepped = step.step;
        let mut regs = step.regs;
        let Some(slot) = regs.first_mut() else {
            continue;
        };
        *slot = Some(into);
        bodies.rewrite(&steps::Rewriting {
            index: defined,
            into: Rewritten {
                opcode,
                regs,
                immediate,
                aux,
                target_index,
                target_offset,
                step: stepped,
            },
        });
        let Some(step) = bodies.steps_mut().get_mut(copy) else {
            continue;
        };
        step.live = false;
        metrics.defined_copies_coalesced += 1;
    }
}

/// Drops a step whose value nothing reads.
///
/// The register file is memory, so a step that writes a register nothing
/// reads is a store to an address nothing loads — the whole step is the cost
/// of writing a value into a place it is never taken out of. There is no
/// other pass here that removes one: [`drop_unreachable`] removes steps
/// nothing *reaches*, and a dead definition is reached every turn.
///
/// # What is asked before a step goes
///
/// * the step writes exactly one integer register and nothing else this pass
///   cannot name, which rules out every call, every frame directive, every
///   counted run, every wide multiply and every atomic;
/// * the register is dead across the two reaches no operand names as well as
///   the ones operands do, which [`touched`] and [`Walked::after`] answer by
///   giving a call and the body's exit the whole of [`abi`] — an argument
///   register is asked about here rather than refused, because refusing it gave
///   up every low register a frontend hands out as working storage;
/// * the row refuses on nothing, which [`::polyasm_format::fault`] states: a
///   division by zero and an overflow-trapping add are refusals a guest can
///   observe, and a refusal dropped because its *answer* was unread is a
///   program that stops stopping;
/// * the row touches no memory at all — not the families [`access`] admits but
///   every one the registry declares — because a load is a read of the guest's
///   own address space and a store is a write to it, and neither is answered
///   for by the fate of the register;
/// * the step transfers nowhere, so dropping it cannot drop an edge;
/// * and the register is dead on every path out of the step, which [`escaping`]
///   answers by walking the body's transfers backwards.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "drop_dead_definitions",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn drop_dead_definitions(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.drop_dead_definitions {
        return;
    }
    let mut dropped: Vec<usize> = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let holds = bodies
            .window(body)
            .iter()
            .any(|step| step.live && self::spare(step).is_some());
        if !holds {
            continue;
        }
        let Some(walk) = self::walked(bodies, body) else {
            continue;
        };
        for at in range.clone() {
            let Some(step) = bodies.steps().get(at) else {
                continue;
            };
            if !step.live {
                continue;
            }
            let Some(register) = self::spare(step) else {
                continue;
            };
            let Some(bit) = self::bit(register) else {
                continue;
            };
            let Some(onward) = walk.after(at) else {
                continue;
            };
            if onward & bit != 0 {
                continue;
            }
            dropped.push(at);
        }
    }
    for at in dropped {
        let Some(step) = bodies.steps_mut().get_mut(at) else {
            continue;
        };
        if !step.live {
            continue;
        }
        step.live = false;
        metrics.dead_definitions_removed += 1;
    }
}

/// Answers the integer register one step exists only to write.
///
/// Nothing for a step that does anything else. The four questions are asked
/// of the registry and never of a list here: what the row writes, what it
/// refuses on, what memory it reaches and where it goes. A row added to any
/// of those families is answered by the registry the day it lands, which is
/// the difference between a guard and a list somebody wrote once.
fn spare(step: &Step) -> Option<Register> {
    let register = self::writes_integer(step)?;
    if ::polyasm_format::packet::effects(step.opcode).is_some()
        || ::polyasm_format::spill::effect(step.opcode).is_some()
    {
        return None;
    }
    if ::polyasm_format::fault::fault(step.opcode).is_some() {
        return None;
    }
    if ::polyasm_format::access::access(step.opcode).is_some() {
        return None;
    }
    if ::polyasm_format::access::run(step.opcode).is_some() {
        return None;
    }
    if step.transfers() {
        return None;
    }
    Some(register)
}

/// Rewrites a branch that leaps over a jump into the branch that jump made.
///
/// `branch cond -> after; jump -> body; after:` and `branch !cond -> body;`
/// reach the same two places, and the second is one step where the first is
/// two. A turn whose test sits above its back edge is written the first way
/// by every producer that emits a test and a back edge separately, and pays a
/// taken transfer for the back edge on top of the test it already paid.
///
/// It is not [`rotate_loops`] a second time. That one moves a *top* test to
/// the bottom and needs the body's shape to do it; this one reads three
/// consecutive steps and needs nothing about what they sit inside, so it
/// reaches the turns rotation leaves behind — including the ones
/// [`coalesce_carried_copies`] has just closed the gap in.
///
/// The jump may not be landed on. A jump something else reaches is a
/// destination as well as a transfer, and dropping it would send whatever
/// reached it to the step behind instead.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "fold_branch_over_jump",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn fold_branch_over_jump(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.fold_branch_over_jump {
        return;
    }
    bodies.mark_landings();
    let mut folded = Vec::new();
    for index in 0..bodies.steps().len() {
        let Some(step) = bodies.steps().get(index) else {
            break;
        };
        if !step.live || !::polyasm_format::transfer::branches(step.opcode) {
            continue;
        }
        let Some(taken) = bodies.live_within(step.target) else {
            continue;
        };
        let Some(over) = u32::try_from_usize(index)
            .and_then(|at| at.checked_add(1))
            .and_then(|after| bodies.live_within(Some(after)))
        else {
            continue;
        };
        let Some(jump) = bodies.steps().get(over.to_usize()) else {
            continue;
        };
        if jump.opcode != Opcode::Jump || jump.landed {
            continue;
        }
        let Some(around) = over
            .checked_add(1)
            .and_then(|after| bodies.live_within(Some(after)))
        else {
            continue;
        };
        let Some(behind) = jump.target else {
            continue;
        };
        if around != taken || behind == taken {
            continue;
        }
        let Some(rewritten) = inverted(step) else {
            continue;
        };
        folded.push((index, over.to_usize(), rewritten, behind));
    }
    for (index, over, rewritten, behind) in folded {
        bodies.rewrite(&steps::Rewriting {
            index,
            into: rewritten,
        });
        let Some(step) = bodies.steps_mut().get_mut(index) else {
            continue;
        };
        step.target = Some(behind);
        let Some(step) = bodies.steps_mut().get_mut(over) else {
            continue;
        };
        step.live = false;
        metrics.branches_folded += 1;
    }
}

/// One comparison and the branch that is its only reader.
///
/// Five values held together rather than passed side by side. `branch` and
/// `compared` are two indices into one arena and the same type, and `lhs` and
/// `rhs` are two registers of one comparison and the same type; a caller
/// handing them over as a tuple could name the branch where the comparison
/// goes, or read a comparison the other way round, and both compile.
#[derive(Copy, Clone, Debug)]
struct Branched {
    /// The branch that tests the comparison's answer.
    branch: usize,
    /// The comparison standing directly in front of it.
    compared: usize,
    /// The row that does both, which the registry names.
    fused: Opcode,
    /// The comparison's left operand.
    lhs: Register,
    /// The comparison's right operand.
    rhs: Register,
}

/// Rewrites a comparison and the branch that reads it into the one row that
/// does both.
///
/// The register file is memory. A comparison answers into a register and the
/// branch behind it tests that register, so a pair that exists to take one
/// transfer costs a condition set, a widening, a store into the file, a load
/// back out of it, a test and the transfer — and the store and the load in
/// the middle are a wait in series with everything either row does. The
/// registry names the row that compares and goes, and where the answer has no
/// other reader the pair is that row.
///
/// [`::polyasm_format::compose::branch_form`] is what names it, and this pass
/// never spells the relation itself: the scalar comparisons answer their branch
/// and everything else answers nothing, held over the whole tag space by the
/// format's own judge rather than by a table here that would go short the day
/// a comparison is added.
///
/// # What is asked before a pair is fused
///
/// * the branch is [`Opcode::BrIf`] or [`Opcode::BrIfNot`]. The second takes
///   its transfer when the comparison is false, so its fused row uses the
///   inverse relation the registry declares. A branch folded over a jump can
///   acquire this polarity before this pass runs;
/// * **nothing lands on the branch**, because a fused row recomputes the
///   comparison where the pair read a register somebody else may have filled,
///   and a path that reached the branch without running the comparison would be
///   answered out of two registers it never set;
/// * the live step directly in front of the branch is a comparison the registry
///   names a branch form for, and it writes exactly the register the branch
///   tests;
/// * and that register is dead once the branch has run, on the taken edge and
///   the fallen-through one alike, which [`Walked::after`] answers.
///
/// Nothing is asked about a landing on the *comparison*. A path arriving
/// there ran the pair from its first row, and the fused row is that pair; the
/// arena's own [`Bodies::live_within`] moves such a landing onto the row that
/// replaced it.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "fuse_branched_comparisons",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn fuse_branched_comparisons(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    if !options.fuse_branched_comparisons {
        return;
    }
    bodies.mark_landings();
    let mut found: Vec<Branched> = Vec::new();
    for body in bodies.bodies() {
        let range = Bodies::range(body);
        let carries = bodies.window(body).iter().any(|step| {
            step.live
                && matches!(step.opcode, Opcode::BrIf | Opcode::BrIfNot)
                && !step.landed
        });
        if !carries {
            continue;
        }
        let Some(walk) = self::walked(bodies, body) else {
            continue;
        };
        let mut behind: Option<usize> = None;
        for at in range.clone() {
            let Some(step) = bodies.steps().get(at) else {
                continue;
            };
            if !step.live {
                continue;
            }
            let tested = behind;
            behind = Some(at);
            if !matches!(step.opcode, Opcode::BrIf | Opcode::BrIfNot)
                || step.landed
            {
                continue;
            }
            let Some(condition) = step.regs[0] else {
                continue;
            };
            let Some(tested) = tested else {
                continue;
            };
            let Some(compared) = bodies.steps().get(tested) else {
                continue;
            };
            let Some(fused) =
                ::polyasm_format::compose::branch_form(compared.opcode)
            else {
                continue;
            };
            let fused = if step.opcode == Opcode::BrIfNot {
                let Some(inverse) = ::polyasm_format::transfer::inverse(fused)
                else {
                    continue;
                };
                inverse
            } else {
                fused
            };
            if self::writes_integer(compared) != Some(condition) {
                continue;
            }
            let (Some(lhs), Some(rhs)) = (compared.regs[1], compared.regs[2])
            else {
                continue;
            };
            let Some(bit) = self::bit(condition) else {
                continue;
            };
            let Some(onward) = walk.after(at) else {
                continue;
            };
            if onward & bit != 0 {
                continue;
            }
            found.push(Branched {
                branch: at,
                compared: tested,
                fused,
                lhs,
                rhs,
            });
        }
    }
    for one in found {
        let Branched {
            branch,
            compared,
            fused,
            lhs,
            rhs,
        } = one;
        let Some(seed) = bodies.steps().get(compared) else {
            continue;
        };
        if !seed.live {
            continue;
        }
        let Some(step) = bodies.steps().get(branch) else {
            continue;
        };
        if !step.live || !matches!(step.opcode, Opcode::BrIf | Opcode::BrIfNot)
        {
            continue;
        }
        let immediate = step.immediate;
        let aux = step.aux;
        let target_index = step.target_index;
        let target_offset = step.target_offset;
        let stepped = step.step;
        let mut regs = step.regs;
        let Some((left, rest)) = regs.split_first_mut() else {
            continue;
        };
        *left = Some(lhs);
        let Some(right) = rest.first_mut() else {
            continue;
        };
        *right = Some(rhs);
        bodies.rewrite(&steps::Rewriting {
            index: branch,
            into: Rewritten {
                opcode: fused,
                regs,
                immediate,
                aux,
                target_index,
                target_offset,
                step: stepped,
            },
        });
        let Some(step) = bodies.steps_mut().get_mut(compared) else {
            continue;
        };
        step.live = false;
        metrics.comparisons_branched += 1;
    }
}

/// One cell of the linear memory a straight run knows the value of.
#[derive(Copy, Clone, Debug)]
struct Cell {
    family: AddressFamily,
    /// The register the address is formed from.
    ///
    /// A [`Register`] and not a number, for the reason
    /// [`::polyasm_format::register`] states: a slot the schema leaves unnamed
    /// decoded as zero, so a cell keyed on a bare number was keyed on `R0`
    /// wherever the address named no register at all.
    base: Register,
    offset: i64,
    /// How far the access reaches, as the registry's own named span.
    ///
    /// A [`Span`] and not a byte count, so that "is this a whole register"
    /// reads as `Span::Eight` rather than as an `8` somebody wrote down. The
    /// registry publishes the seven spans an access can have; a number here
    /// would be an eighth statement of them.
    width: Span,
    /// The register whose value the cell holds, and the file it is in.
    ///
    /// The file is carried and not assumed. A float load and an integer load
    /// of the same eight bytes at the same base and offset agree on every
    /// other field of this cell, so a cell that named its register by number
    /// alone let the second be answered out of the first: the rewrite is an
    /// `Xmov`, which reads the integer file, and the number it is handed is
    /// a float register. Nothing about that is a vector problem; it is what a
    /// cell without a file does to the float bank.
    held: Filed,
    /// Whether that register is exactly what a load would answer.
    whole: bool,
    /// The store that wrote the cell, when nothing has read it since, and
    /// `None` once a load or an overlapping store has cleared it.
    store: Option<u32>,
}

/// One access this pass holds a cell against.
///
/// The displacement and the width of an access, which both [`Cell::overlaps`]
/// and [`Cell::names`] read. They arrived as bare parameters beside a base
/// register number, and the base is a `u8` while the displacement is an `i64`,
/// so the compiler caught that pair; nothing caught a caller reading one
/// access's width beside another's displacement.
#[derive(Copy, Clone, Debug)]
struct Reach {
    /// The displacement the access spells.
    offset: i64,
    /// How far the access reaches, as the registry's own named span.
    width: Span,
}

/// One access, its base and the file it answers into, held against a cell.
#[derive(Copy, Clone, Debug)]
struct Naming<'a> {
    /// What the registry says the access does to memory.
    memory: &'a Access,
    /// The register the address is formed from.
    base: Register,
    /// The displacement the access spells.
    offset: i64,
    /// The file the access reads into or writes out of.
    bank: Bank,
}

/// One cell, and the table it is being pushed onto.
///
/// `capacity` is how many cells the table may hold and `cell` is the one being
/// added. Both stood after the table as bare parameters.
struct Pushing<'a> {
    /// The cells this straight run knows the values of.
    cells: &'a mut Vec<Cell>,
    /// How many cells the run may carry at once.
    capacity: usize,
    /// The cell being added.
    cell: Cell,
}

/// One file and one width, which together name the row a forward becomes.
#[derive(Copy, Clone, Debug)]
struct Copying {
    /// The file the value being copied is in.
    bank: Bank,
    /// Whether the cell holds exactly what a load would answer.
    whole: bool,
}

impl Cell {
    #[inline]
    fn overlaps(&self, named: &Reach) -> bool {
        let &Reach { offset, width } = named;
        let end = self.offset.saturating_add(self.width.bytes().to_i64());
        offset < end
            && self.offset < offset.saturating_add(width.bytes().to_i64())
    }

    /// Whether this is the cell an access of that shape, through that base
    /// and that displacement, into that file would be answered out of.
    ///
    /// Asked in two places of one arm and written once, because a load that
    /// is answered out of a cell has to leave that same cell behind: the two
    /// questions are the same question and a table that found a cell by one
    /// spelling and replaced it by another kept both.
    #[inline]
    fn names(&self, named: &Naming<'_>) -> bool {
        let &Naming {
            memory,
            base,
            offset,
            bank,
        } = named;
        self.family == memory.family
            && self.base == base
            && self.offset == offset
            && self.width == memory.width
            && self.held.bank == bank
    }
}

/// Answers a reload from the register the value sits in, and drops a
/// store nothing between it and its overwrite could read.
///
/// Two stores to one cell with nothing that reads memory between them leave
/// only the second observable, because a straight run reaches nothing that
/// could look. A call, a branch, a landing or an access this pass cannot
/// place all end the run.
///
/// # A load destroys a register whether or not it is answered out of a cell
///
/// Every cell of the table names two registers: the one it is held in and
/// the one its address is formed from. A step that writes either of them
/// destroys the cell, and that is what the [`names_written`] arm and the arm
/// that opens a fresh cell both ask.
///
/// The register answer is not the whole of what a step does, so the memory
/// question is asked first: [`writes_memory`] names every row that leaves
/// bytes changed where no cell here is keyed — an atomic among them, which
/// writes a register *and* the bytes at its address — and the table is
/// dropped whole for those.
///
/// A load answered out of a cell is a load all the same, and it writes its
/// destination all the same. That arm asked nothing: it repointed the cell it
/// had been answered out of and left every other cell standing, so a cell
/// held in the destination went on naming a register the load had just
/// written over, and a cell whose *base* was the destination went on naming
/// an address that no longer existed. The next forward out of such a cell is
/// emitted as a copy from a register holding something else, and where the
/// value forwarded was a pointer, what comes out is a store through a base
/// holding nothing.
///
/// That is not a refusal and no census can see it: the record links, the walk
/// runs, and one store lands at the displacement alone. Both frontends stood
/// on it, because the table is downstream of either lowering and neither one
/// can see it — a frontend that never handed a live base away still had the
/// base taken here.
///
/// So the write is applied once, to the whole table, on both paths. What is
/// answered out of a cell is read before it, because the read of a load
/// happens before its write and a load through its own base is exactly that
/// order.
///
/// # A load into its own base opens no cell
///
/// Applying the write to the standing table is not the whole of it, because
/// the cell the load opens is not in the table yet when the write is applied.
/// A load whose destination is the register its address was formed from is
/// the one case where the two collide: the cell would be keyed on a base the
/// load has just written over, so it is stale in the instant it is opened,
/// and the next load spelling the same base and displacement is a load from
/// somewhere else entirely that this table answers out of a register.
///
/// What came out was a move where a load belonged. `regex-stage-1` and
/// `regex-stage-2` both stopped on it: a discriminant read that way stood at
/// the *address* of the element rather than its value, `0x00098130` where
/// `0x00000001` was owed, and a switch over it left by the arm that panics.
/// With the cell refused both exports walk, and the load is emitted.
///
/// Only the integer file is asked about, because a float destination is not a
/// register any address is formed from and cannot be the base of anything.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "forward_memory",
    level = tracing::Level::INFO,
    skip(named),
))]
pub fn forward_memory(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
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
            if step.landed
                || step.transfers()
                || ::polyasm_format::transfer::calls(step.opcode)
            {
                cells.clear();
                if step.transfers()
                    || ::polyasm_format::transfer::calls(step.opcode)
                {
                    continue;
                }
            }
            match access(step.opcode) {
                Some(memory) if !memory.whole => cells.clear(),
                Some(memory)
                    if matches!(
                        memory.direction,
                        Direction::ReadModifyWrite
                    ) =>
                {
                    cells.clear();
                }
                Some(memory) if matches!(memory.direction, Direction::Read) => {
                    let (Some(base), Some(answered)) =
                        (step.regs[1], names_first(step))
                    else {
                        cells.clear();
                        continue;
                    };
                    let offset = step.immediate;
                    let naming = Naming {
                        memory: &memory,
                        base,
                        offset,
                        bank: answered.bank,
                    };
                    let reach = Reach {
                        offset,
                        width: memory.width,
                    };
                    let hit = cells.iter().position(|cell| cell.names(&naming));
                    for cell in cells.iter_mut() {
                        if cell.base != base || cell.overlaps(&reach) {
                            cell.store = None;
                        }
                    }
                    let held = hit
                        .filter(|_| options.forward_loads)
                        .and_then(|hit| cells.get(hit))
                        .map(|cell| (cell.held, cell.whole));
                    if let Some((source, whole)) = held {
                        forwarded.push((index, source, whole));
                    }
                    cells.retain(|cell| {
                        cell.held != answered
                            && !(answered.bank == Bank::Integer
                                && cell.base == answered.register)
                            && !cell.names(&naming)
                    });
                    let base_survives = !(answered.bank == Bank::Integer
                        && answered.register == base);
                    let opened = base_survives.then_some(Cell {
                        family: memory.family,
                        base,
                        offset,
                        width: memory.width,
                        held: answered,
                        whole: true,
                        store: None,
                    });
                    if let Some(cell) = opened {
                        push_cell(Pushing {
                            cells: &mut cells,
                            capacity: options.forward_cells,
                            cell,
                        });
                    }
                }
                Some(memory) => {
                    let (Some(base), Some(stored)) =
                        (step.regs[1], names_first(step))
                    else {
                        cells.clear();
                        continue;
                    };
                    let offset = step.immediate;
                    let reach = Reach {
                        offset,
                        width: memory.width,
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
                        !same && cell.base == base && !cell.overlaps(&reach)
                    });
                    if let Some(overwritten) = overwritten
                        && options.drop_dead_stores
                    {
                        dropped.push(overwritten);
                    }
                    push_cell(Pushing {
                        cells: &mut cells,
                        capacity: options.forward_cells,
                        cell: Cell {
                            family: memory.family,
                            base,
                            offset,
                            width: memory.width,
                            held: stored,
                            whole: matches!(memory.width, Span::Eight),
                            store: u32::try_from(index).ok(),
                        },
                    });
                }
                None if writes_memory(step.opcode) => cells.clear(),
                None => match self::names_written(step) {
                    Some(named) => cells.retain(|cell| {
                        cell.held != named
                            && !(named.bank == Bank::Integer
                                && cell.base == named.register)
                    }),
                    None => match written(step.opcode) {
                        Written::Nothing => {}
                        Written::Memory
                        | Written::Spill
                        | Written::One(_)
                        | Written::Halves { .. }
                        | Written::Unnamed
                        | Written::Called => cells.clear(),
                    },
                },
            }
        }
    }
    for (index, held, whole) in forwarded {
        let Some(Some(destination)) =
            bodies.steps().get(index).map(|step| step.regs[0])
        else {
            continue;
        };
        if whole && destination == held.register {
            let Some(step) = bodies.steps_mut().get_mut(index) else {
                continue;
            };
            step.live = false;
        } else {
            let Some(opcode) = copying(&Copying {
                bank: held.bank,
                whole,
            }) else {
                continue;
            };
            bodies.rewrite(&steps::Rewriting {
                index,
                into: Rewritten {
                    opcode,
                    regs: [
                        Some(destination),
                        Some(held.register),
                        None,
                        None,
                        None,
                        None,
                    ],
                    immediate: 0,
                    aux: 0,
                    target_index: 0,
                    target_offset: 0,
                    step: 0,
                },
            });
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
const fn copying(named: &Copying) -> Option<Opcode> {
    let &Copying { bank, whole } = named;
    Some(match (bank, whole) {
        (Bank::Integer, true) => Opcode::Xmov,
        (Bank::Integer, false) => Opcode::Zext32,
        (Bank::Float, true) => Opcode::Fmov,
        (Bank::Float, false) | (Bank::Vector, _) => return None,
    })
}

fn push_cell(named: Pushing<'_>) {
    let Pushing {
        cells,
        capacity,
        cell,
    } = named;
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
    skip(named),
))]
pub fn drop_identity_moves(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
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
    skip(named),
))]
pub fn run(named: Passing<'_>) {
    let Passing {
        bodies,
        options,
        metrics,
    } = named;
    // SAFETY: every body and every step in this arena entered through
    // `Bodies::push_body` or `Bodies::push_step`, both of which refuse once
    // the count would leave the `u32` numbering, so both lengths fit.
    unsafe {
        metrics.records = u32::from_usize_unchecked(bodies.bodies().len());
        metrics.steps_in = u32::from_usize_unchecked(bodies.steps().len());
    }
    let floor = Ord::max(options.sweeps, MINIMUM_SWEEPS);
    let ceiling = Ord::max(floor, SWEEP_CEILING);
    let mut swept = 0_usize;
    while swept < ceiling {
        let before = *metrics;
        elide_frames(Passing {
            bodies,
            options,
            metrics,
        });
        drop_identity_moves(Passing {
            bodies,
            options,
            metrics,
        });
        thread_jumps(Passing {
            bodies,
            options,
            metrics,
        });
        drop_unreachable(Passing {
            bodies,
            options,
            metrics,
        });
        rotate_loops(Passing {
            bodies,
            options,
            metrics,
        });
        coalesce_carried_copies(Passing {
            bodies,
            options,
            metrics,
        });
        coalesce_defined_copies(Passing {
            bodies,
            options,
            metrics,
        });
        drop_dead_definitions(Passing {
            bodies,
            options,
            metrics,
        });
        fold_branch_over_jump(Passing {
            bodies,
            options,
            metrics,
        });
        fuse_branched_comparisons(Passing {
            bodies,
            options,
            metrics,
        });
        forward_memory(Passing {
            bodies,
            options,
            metrics,
        });
        swept = swept.saturating_add(1);
        if swept >= floor && *metrics == before {
            break;
        }
    }
    // Labels are required even when every optional rewrite is disabled.
    // Recompute after the last rewrite so a removed landing resolves to the
    // surviving instruction that emission will actually write.
    bodies.mark_landings();
    let live = bodies.steps().iter().filter(|step| step.live).count();
    // SAFETY: the live steps are a subset of the arena, which
    // `Bodies::push_step` proved fits the `u32` numbering.
    metrics.steps_out = unsafe { u32::from_usize_unchecked(live) };
}
