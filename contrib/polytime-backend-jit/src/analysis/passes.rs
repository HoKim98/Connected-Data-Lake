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
use ::polyasm_format::register::Register;
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive, U64Primitive};

use crate::analysis::{
    metrics::Metrics,
    options::ShapeOptions,
    steps::{self, Bodies, Body, Rewritten, Step},
};
use crate::consts::{MINIMUM_SWEEPS, UNGUARDED_ADDRESS_BYTES};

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

/// What one step writes into the register file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Written {
    /// Nothing in the file changed.
    None,
    /// Exactly this register of this file changed.
    One(Filed),
    /// Something changed that this pass cannot name.
    Unknown,
}

/// Answers what one step leaves in the register file.
///
/// The schema match below names **every** operand schema and carries no `_`
/// arm. A catch-all here reads as caution and is the opposite: a schema split
/// in two upstream keeps compiling and every row that moved lands silently on
/// `Unknown`, which this pass reads as "give up on that register". Three rows
/// had already moved that way — a refusal, a wide float constant and a
/// counter-relative address each left a schema this named and arrived at one
/// it did not — and nothing said so. Exhaustive, the next split is a compile
/// error naming this line.
fn written(step: &Step) -> Written {
    if ::polyasm_format::transfer::calls(step.opcode) {
        return Written::Unknown;
    }
    if matches!(step.opcode, Opcode::PushFrameSave | Opcode::PopFrameRestore) {
        return Written::Unknown;
    }
    if step.transfers() {
        return Written::None;
    }
    if let Some(access) = access(step.opcode) {
        return match access.direction {
            Direction::Read | Direction::ReadModifyWrite => {
                names_first(step).map_or(Written::Unknown, Written::One)
            }
            Direction::Write => Written::None,
        };
    }
    if ::polyasm_format::access::run(step.opcode).is_some() {
        return Written::Unknown;
    }
    match step.opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::RegisterIndirect
        | OperandLayout::JumpTable => Written::None,
        OperandLayout::Register
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersU8
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::SelectRegisters
        | OperandLayout::AccumulateRegisters
        | OperandLayout::ThreeRegisters => {
            names_first(step).map_or(Written::Unknown, Written::One)
        }
        OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegistersU8
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic => Written::Unknown,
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
        let calls = ::polyasm_format::transfer::calls(step.opcode);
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
                && let Some(next) =
                    index.checked_add(1).and_then(|at| bodies.live_within(Some(at)))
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
/// `swapped` is read and is not optional. The registry spells only `<` and
/// `<=` between two registers and says `>` by reading the operands the other
/// way round, so the negation of `a < b` is `<=` read backwards. Dropping the
/// swap on those eight rows compiles, rotates, and compares the guest's `b`
/// where it wrote `a`.
///
/// It answers the whole row and not an opcode beside some registers, because
/// thirty-two of the fifty-four branch rows carry their comparand in the
/// unsigned word: an inverse that handed back two fields would leave that
/// word behind, and the rotated branch would compare against whatever the
/// step it overwrote had been carrying.
fn inverted(head: &Step) -> Option<Rewritten> {
    let inverse = ::polyasm_format::transfer::inverse(head.opcode)?;
    let mut regs = head.regs;
    if inverse.swapped {
        regs[0] = head.regs[1];
        regs[1] = head.regs[0];
    }
    Some(Rewritten {
        opcode: inverse.opcode,
        regs,
        immediate: head.immediate,
        aux: head.aux,
        target_index: head.target_index,
        target_offset: head.target_offset,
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
    match written(step) {
        Written::One(filed) if matches!(filed.bank, Bank::Integer) => {
            Some(filed.register)
        }
        Written::One(_) | Written::None | Written::Unknown => None,
    }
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
/// A body carrying a step whose write this pass cannot name is left alone
/// entirely. That is every call, every frame directive, every counted run and
/// every atomic: each of them reaches registers that no operand of theirs
/// names, and a rename that could not see those reaches would move a value
/// out from under one. The same holds for a jump table, whose arms live in
/// the table arena and not in [`Step::target`], so a walk that reads targets
/// alone cannot see where it lands.
///
/// Then, for one copy:
///
/// * the step after it is an unconditional jump back to at or before the
///   definition, which is what makes this a turn rather than a straight run;
/// * exactly one live step of the body writes `from`, it sits inside the
///   turn, and it names `from` in its destination alone;
/// * nothing outside `defined..=copy` names `from`, so the rename cannot be
///   seen from outside the turn;
/// * nothing after the copy names `into`, so what the turn leaves in `into`
///   is read by nothing;
/// * nothing strictly between the definition and the copy names `into`,
///   because after the rename `into` carries the new value there and the turn
///   as written carries the old one;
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
        let opaque = bodies.window(body).iter().any(|step| {
            step.live
                && (matches!(written(step), Written::Unknown)
                    || step.opcode == Opcode::BrTable32)
        });
        if opaque {
            continue;
        }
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
                continue;
            };
            if defined < header || defined >= copy {
                continue;
            }
            let Some(seed) = bodies.steps().get(defined) else {
                continue;
            };
            let banks = seed.opcode.banks();
            let seeds_elsewhere = banks
                .slots()
                .iter()
                .zip(seed.regs.iter())
                .skip(1)
                .any(|(bank, named)| {
                    matches!(bank, Some(Bank::Integer))
                        && *named == Some(from)
                });
            if seeds_elsewhere {
                continue;
            }
            let confined = range.clone().all(|at| {
                let Some(other) = bodies.steps().get(at) else {
                    return true;
                };
                if !other.live {
                    return true;
                }
                let inside = at >= defined && at <= copy;
                let between = at > defined && at < copy;
                let landed = at > defined && at <= copy && other.landed;
                let backwards = inside
                    && other
                        .target
                        .is_some_and(|at| at.to_usize() < defined);
                (inside || !names_integer(other, from))
                    && (at <= copy || !names_integer(other, into))
                    && (!between || !names_integer(other, into))
                    && !landed
                    && !backwards
            });
            if !confined {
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
/// destroys the cell, and that is what the [`Written::One`] arm and the arm
/// that opens a fresh cell both ask.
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
                    push_cell(Pushing {
                        cells: &mut cells,
                        capacity: options.forward_cells,
                        cell: Cell {
                            family: memory.family,
                            base,
                            offset,
                            width: memory.width,
                            held: answered,
                            whole: true,
                            store: None,
                        },
                    });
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
                None => match written(step) {
                    Written::None => {}
                    Written::One(named) => cells.retain(|cell| {
                        cell.held != named
                            && !(named.bank == Bank::Integer
                                && cell.base == named.register)
                    }),
                    Written::Unknown => cells.clear(),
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
    for _ in 0..Ord::max(options.sweeps, MINIMUM_SWEEPS) {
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
        fold_branch_over_jump(Passing {
            bodies,
            options,
            metrics,
        });
        forward_memory(Passing {
            bodies,
            options,
            metrics,
        });
    }
    let live = bodies.steps().iter().filter(|step| step.live).count();
    // SAFETY: the live steps are a subset of the arena, which
    // `Bodies::push_step` proved fits the `u32` numbering.
    metrics.steps_out = unsafe { u32::from_usize_unchecked(live) };
}
