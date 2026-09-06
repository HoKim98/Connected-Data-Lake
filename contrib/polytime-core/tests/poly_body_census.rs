//! Counts named bodies of one `.poly` row by row, with the denominators.
//!
//! # Why a second census gate
//!
//! [`::polyasm_format::census`] answers a whole image, and a whole image is
//! the wrong denominator for the question standing today. Fifteen cases run
//! behind wasmtime and twelve of them are `malloc` shaped, and the six
//! single-shot ones are behind by one even factor, which is the fixed cost of
//! one allocate-and-release pair. That pair is four bodies of the guest's
//! allocator, and a count over the whole image divides their rows by a
//! hundred thousand steps that never run in it.
//!
//! So the census is opened per record here, and the records are picked by the
//! name the compiler gave the body. Each body's row counts are reported
//! beside that body's own step count **and** beside the image's, so a row
//! standing forty times is read against the forty-something steps it shares a
//! body with and never against the image.
//!
//! # Why the bodies are named in the environment
//!
//! A name written here would be a name this crate states about a guest it
//! does not own. The bodies are handed in as substrings of the mangled
//! symbols, and every body whose name holds one is counted under it; the
//! reading reports how many bodies matched each substring, so a substring
//! that matched nothing and a substring that matched fifty are both visible
//! rather than answering an empty table.
//!
//! # The canary it carries
//!
//! The per-body counts are summed over every record of the image and the sum
//! is required to equal the whole-image census on the rows axis and on the
//! steps axis. A per-body walk that skipped a body, double-counted one, or
//! read a neighbouring record's steps fails there. That is the denominator
//! this file exists to keep: eleven plausible counts have been wrong today
//! and a denominator caught every one.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
};

use ::polyasm_format::{
    Spanned,
    access::Direction,
    bank::{Bank, banks},
    cell::{Cell, Reaching, Touching, carried, touching},
    census::Census,
    compose::{Reading, Stepping, reading, reversed_form, stepped_form},
    decode_container, decode_sections,
    executable::{Opcode, OperandLayout},
    idle::{Idle, idle},
    immediate::{Immediate, immediate},
    place::moves,
    register::Register,
    transfer::{Onward, calls, onward, reach},
    width::{seated, seating_row, width},
};
use ::polytime_core::{
    geometry::{guest_address_bytes, guest_page_bytes, stack_base},
    machine::{Kept, Seated, Seating, kept},
    portable::{
        decode::{Program, decode},
        link::{Linkable, link},
    },
};

/// The extent the image's heap boundary records are placed against.
///
/// The same answer [`poly_census`] takes, and taken by call rather than
/// written: this run's own geometry where the host states a stack, and the
/// ceiling a guest can name less the unreadable page above it where it does
/// not. No axis this file reports moves with it.
fn heap_end() -> Option<u64> {
    stack_base().or_else(|| {
        guest_address_bytes()
            .checked_sub(u64::try_from(guest_page_bytes()).ok()?)
    })
}

/// Answers the linked, decoded program one `.poly` file holds.
///
/// Every stage between the bytes and the count is the one the runtime walks,
/// so what is counted here is the program that runs.
fn program(path: &str) -> Program {
    let bytes = fs::read(path).expect("the image reads");
    let view = decode_container(&bytes).expect("the image is a container");
    let sections = match view.spanned() {
        Spanned::Table { sections } => {
            decode_sections(sections).expect("the image has sections")
        }
        Spanned::Domained { .. } => {
            ::polyasm::decode(&bytes).expect("the image is a module").sections
        }
    };
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: heap_end(),
    })
    .expect("the image links");
    decode(&linked.functions).expect("the image decodes")
}

/// Answers one path the run was told to read.
fn named(variable: &str) -> String {
    env::var(variable)
        .unwrap_or_else(|_| panic!("{variable} names what this run reads"))
}

/// Answers the census of one record's body, and nothing where the program
/// defines no body for it.
///
/// One record is opened and its steps counted through that one borrow, so no
/// adjacency is ever formed across a body boundary — the same promise
/// [`Program::census`] makes, held here for one body at a time.
fn body_census(program: &Program, record: u32) -> Option<Census> {
    let (_, body) = program.body_of(record)?;
    let mut census = Census::EMPTY;
    {
        let mut recording = census.record();
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            recording.step(&fields);
        }
    }
    Some(census)
}

/// What one body's steps answered when each was asked whether it states
/// anything, and how many of them the question can be asked of at all.
///
/// `asked` is the denominator and it is not the body's step count: three
/// families of rows can answer [`idle`] and every other row answers nothing
/// by construction, so a count of idle steps against the body's whole size
/// would be a share of a population the question never reached. Eleven
/// readings went wrong today and a denominator caught every one.
struct Asked {
    /// Steps of a row [`idle`] can answer for.
    asked: u64,

    /// Steps that open or close a frame of no bytes and no mask.
    empty: u64,

    /// Steps that seat one register against itself.
    reseated: u64,

    /// Of the reseated ones, those [`kept`] answers [`Kept::Whole`] for.
    ///
    /// The cell already stood cleared above the value when the row ran, so
    /// deleting the row leaves every reader the same bits. This is the count
    /// a machine may act on and the only one of the three that is a saving.
    reseated_whole: u64,

    /// Of the reseated ones, those [`kept`] answers [`Kept::Parted`] for
    /// against a writer this body reached.
    reseated_parted: u64,

    /// Of the reseated ones, those no writer of this body reached.
    ///
    /// A machine that cannot state `before` says [`Seated::Kept`], which
    /// parts the cell and costs the fold. Counted apart from
    /// [`Asked::reseated_parted`] because the two are not the same fact: one
    /// is a cell that genuinely holds something above the value, the other is
    /// a question this walk could not reach, and summing them would report a
    /// property of the guest as a property of the walk.
    reseated_unknown: u64,

    /// Steps that carry a register's bits into that same register.
    restated: u64,
}

/// What one row leaves above the value it writes, in the format's own words.
///
/// Two calls and no third table. [`seated`] states it for every row that
/// leaves fewer than sixty-four defined bits in an integer register, and its
/// [`Extension`](::polyasm_format::width::Extension) carries the sign, which
/// is the half a `bool` collapses. [`Width::is_narrowed`] states it for the
/// arithmetic rows the registry spells at the low width, whose answer the
/// format itself describes as *filled from a zero above bit thirty-one*.
///
/// A row that says neither defines the whole register, so what stands above
/// the value is the row's own bits and the answer is [`Seated::Kept`]. That
/// is the safe arm in the sense [`kept`] documents: it refuses folds rather
/// than granting them.
fn leaves(opcode: Opcode) -> Seated {
    if let Some(carried) = seated(opcode) {
        return match carried.is_signed() {
            true => Seated::Kept,
            false => Seated::Cleared,
        };
    }
    match width(opcode) {
        Some(carried) if carried.is_narrowed() => Seated::Cleared,
        Some(_) | None => Seated::Kept,
    }
}

/// The integer register one row defines, and nothing where it defines none.
///
/// The row's first schema slot, taken only where [`banks`] names it the
/// integer file and the row is not an access that writes memory. Both guards
/// are load-bearing and neither is read off the opcode's name: a store's
/// first slot is the value it reads *out*, so a walk that took it would
/// record the store's own filling against a register the store never wrote,
/// and a float or vector row's first slot indexes a file this question says
/// nothing about.
fn defines(step: &::polyasm_format::decode::Fields<'_>) -> Option<Register> {
    let Some(Bank::Integer) = banks(step.opcode).slots()[0] else {
        return None;
    };
    if let Some(access) = step.opcode.access() {
        let Direction::Read = access.direction else {
            return None;
        };
    }
    step.registers[0]
}

/// Answers what one record's steps state, where they state nothing.
fn asked(program: &Program, record: u32) -> Asked {
    let mut held = Asked {
        asked: 0,
        empty: 0,
        reseated: 0,
        reseated_whole: 0,
        reseated_parted: 0,
        reseated_unknown: 0,
        restated: 0,
    };
    let Some((_, body)) = program.body_of(record) else {
        return held;
    };
    let mut standing: BTreeMap<Register, Seated> = BTreeMap::new();
    for instruction in body {
        let Some(fields) = program.fields(instruction) else {
            continue;
        };
        if matches!(
            fields.opcode.operand_layout(),
            OperandLayout::TwoU16 | OperandLayout::U32
        ) || moves(fields.opcode)
            || seating_row(fields.opcode) == Some(fields.opcode)
        {
            held.asked = held.asked.saturating_add(1);
        }
        match idle(&fields) {
            Some(Idle::Empty) => held.empty = held.empty.saturating_add(1),
            Some(Idle::Reseated) => {
                held.reseated = held.reseated.saturating_add(1);
                match defines(&fields).and_then(|cell| standing.get(&cell)) {
                    Some(before) => match kept(Seating {
                        before: *before,
                        folded: *before,
                        standing: leaves(fields.opcode),
                    }) {
                        Kept::Whole => {
                            held.reseated_whole =
                                held.reseated_whole.saturating_add(1);
                        }
                        Kept::Parted => {
                            held.reseated_parted =
                                held.reseated_parted.saturating_add(1);
                        }
                    },
                    None => {
                        held.reseated_unknown =
                            held.reseated_unknown.saturating_add(1);
                    }
                }
            }
            Some(Idle::Restated) => {
                held.restated = held.restated.saturating_add(1);
            }
            None => {}
        }
        if calls(fields.opcode)
            || matches!(onward(fields.opcode), Onward::Leaves)
            || reach(fields.opcode).is_some()
        {
            standing.clear();
        }
        if let Some(cell) = defines(&fields) {
            standing.insert(cell, leaves(fields.opcode));
        }
    }
    held
}

/// What one body's guest-memory steps reach, read off their own operands.
///
/// Every field is a count and every count has a denominator standing beside
/// it in this same struct, because a share of an unnamed population is the
/// shape twelve readings went wrong in.
#[derive(Default)]
struct Reached {
    /// Steps whose row carries a two-register unsigned constant.
    carried: u64,

    /// Of those, the ones whose written register is the base the very next
    /// step addresses through.
    carried_feeding: u64,

    /// Of those, the ones the image spells `Xadd64U32`.
    carried_adds: u64,

    /// Of the feeding ones, the ones spelled `Xadd64U32`.
    carried_adds_feeding: u64,

    /// Distinct cells the reads reach.
    cells: u64,

    /// Adjacent pairs of steps that fold into one stepped row.
    folded: u64,

    /// Step indices this body is entered at, read the way `roads` says.
    landings: u64,

    /// Steps whose operands are read at their own site.
    own: u64,

    /// Steps whose operands are read at the site of the row they fold into.
    absorbed: u64,

    /// Steps whose operands are read at the site of whatever fused them.
    paired: u64,

    /// Steps whose row has a reversed twin.
    reversible: u64,

    /// Steps that read a cell.
    reads: u64,

    /// Steps that reach the frame rather than the guest's own data.
    frame_touches: u64,

    /// Of those, the ones that read.
    frame_reads: u64,

    /// Of those, the ones that write.
    frame_writes: u64,

    /// Reads of a cell some earlier read of that same cell stands before.
    repeats: u64,

    /// Of those, the ones nothing between blocks and whose earlier touch is
    /// itself a read.
    repeats_clear: u64,

    /// Of those, the ones nothing between blocks and whose earlier touch is
    /// the write that put the value there.
    repeats_from_store: u64,

    /// Of those, the ones a control transfer or a landing stands between.
    repeats_crossed: u64,

    /// Of those, the ones a write of the base register stands between.
    repeats_rebased: u64,

    /// Of those, the ones a write of that same cell stands between.
    repeats_stored: u64,

    /// Of those, the ones a write of some other cell stands between.
    repeats_aliased: u64,

    /// Crossed pairs whose whole crossing is one kind, by kind.
    only_call: u64,

    /// Crossed pairs whose whole crossing is a branch that reaches
    /// elsewhere.
    only_conditional: u64,

    /// Crossed pairs whose whole crossing is a landing.
    only_landing: u64,

    /// Crossed pairs whose whole crossing is an unconditional jump.
    only_jump: u64,

    /// Crossed pairs whose whole crossing is a return.
    only_ret: u64,

    /// Crossed pairs whose whole crossing is a jump table.
    only_table: u64,

    /// Crossed pairs whose whole crossing is a stop.
    only_trap: u64,

    /// Crossed pairs whose crossing is more than one kind.
    mixed: u64,

    /// Unconditional jumps this body spells.
    jumps: u64,

    /// Of those, the ones whose landing is the step standing directly after
    /// them.
    jumps_threading: u64,

    /// Of those, the ones whose landing names them as its only predecessor,
    /// so removing the jump removes the landing with it.
    jumps_threading_alone: u64,

    /// Jumps that stand in at least one crossed pair, counted per jump and
    /// never per pair.
    jumps_crossing: u64,

    /// Of those, the ones whose landing is the step directly after them.
    jumps_threading_crossing: u64,

    /// Crossed pairs a branch that reaches elsewhere stands in, whatever
    /// else does.
    has_conditional: u64,

    /// Crossed pairs an unconditional jump stands in.
    has_jump: u64,

    /// Crossed pairs a landing stands in.
    has_landing: u64,

    /// Crossed pairs a return stands in.
    has_ret: u64,

    /// Crossed pairs a jump table stands in.
    has_table: u64,

    /// Crossed pairs a stop stands in.
    has_trap: u64,

    /// Crossed pairs a call stands in, whatever else does.
    call_pairs: u64,

    /// Of those, the ones where no callee named at compile time touches the
    /// displacement the pair reads.
    call_idle: u64,

    /// Of those, the ones where some call between names no callee this image
    /// resolves.
    call_unknown: u64,

    /// Pairs whose whole crossing is one branch that reaches elsewhere and
    /// whose cell is read on both roads out of it.
    hoistable: u64,

    /// Writes of a cell that some later touch of that same cell follows.
    stores_touched: u64,

    /// Of those, the ones whose next touch of the cell is another write,
    /// with nothing between.
    stores_dead: u64,

    /// Steps that write a cell.
    writes: u64,
}

/// Answers the constant one step carries, read the way its row declares it.
///
/// Two readings of two fields and never one, because `Xadd64U32` and
/// `Xband64S32` are one schema, one field width and two readings of the same
/// four bytes.
fn constant(step: &::polyasm_format::decode::Fields<'_>) -> i64 {
    match immediate(step.opcode) {
        Some(Immediate::Signed) => step.immediate,
        Some(Immediate::Unsigned) => i64::from(step.auxiliary),
        None => 0,
    }
}

/// How a walk reads the control flow standing between two touches of one
/// cell.
///
/// Two readings of one body, and the whole reason this is a value: the
/// coarse one calls every branch and every landing a crossing, and the
/// straight one asks whether the branch reaches anywhere but the step after
/// it and whether the landing is entered from anywhere but the step before
/// it. A branch to its own next step forks nothing and a landing entered only
/// from the step above it joins nothing, and a walk that counted either as a
/// crossing counts a straight road as a fork.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Roads {
    /// Any branch, call or landing between is a crossing.
    Coarse,

    /// Only a branch that reaches elsewhere, a call, a row control never
    /// continues past, or a landing entered from elsewhere is a crossing.
    Straight,

    /// As [`Roads::Straight`], and a landing control reaches by exactly one
    /// road is not a crossing either.
    ///
    /// **Counted and not claimed.** A landing with one way in is a join of
    /// one road with nothing, and whether the road it joins is the road the
    /// earlier touch stood on is a question about where that one predecessor
    /// is — which this reading does not ask. It is here to answer *how many
    /// pairs the relaxation would reach*, and the answer is a bound and not
    /// a permission.
    Single,

    /// As [`Roads::Straight`], and an unconditional jump whose landing is the
    /// step standing directly after it is not a crossing either.
    ///
    /// **The reading that catches an over-refusal in this walk itself.**
    /// [`onward`] answers `Leaves` for every jump, which is true of the row,
    /// and a jump to its own next step leaves for the place control was going
    /// anyway. A walk that called it a fork refused every pair it stood in,
    /// and 1,415 of 1,531 refusals have a jump in them.
    Threaded,
}

/// One body, and how its control flow is read.
struct Walking<'a> {
    /// The program the body belongs to.
    program: &'a Program,

    /// The record whose body is walked.
    record: u32,

    /// How the flow between two touches is read.
    roads: Roads,

    /// Every displacement each record's own body touches, so a call between
    /// two reads can be asked whether it reaches the cell at all.
    touched: &'a BTreeMap<u32, BTreeSet<i32>>,
}

/// Answers every displacement each record's own body touches.
///
/// One record's own steps and not its callees', which makes a call answered
/// *idle* here an upper bound: a callee that reaches the cell through a
/// second call is not seen. The bound is named rather than hidden, and it is
/// the honest direction for a count that is about to be handed to somebody
/// who would act on it.
fn touched(program: &Program) -> BTreeMap<u32, BTreeSet<i32>> {
    let mut held = BTreeMap::new();
    for record in program.records().collect::<Vec<_>>() {
        let Some((_, body)) = program.body_of(record) else {
            continue;
        };
        let mut cells = BTreeSet::new();
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            let Some(touch) = touching(&fields) else {
                continue;
            };
            cells.insert(touch.cell().displacement);
        }
        held.insert(record, cells);
    }
    held
}

/// What stands in the stretch between two touches of one cell, by kind.
///
/// Presence and not a count, because the question is which repairs a pair
/// would need and a pair needing two of them needs both whether one of them
/// stands twice.
#[derive(Default)]
struct Crossed {
    /// Some call stands between.
    call: bool,

    /// Some callee named by a call between is one this image does not
    /// resolve.
    call_unknown: bool,

    /// Every record a call between enters.
    callees: BTreeSet<u32>,

    /// Some branch that reaches elsewhere stands between.
    conditional: bool,

    /// The index of the one such branch, absent where there is not exactly
    /// one.
    conditional_at: Option<usize>,

    /// Some unconditional jump stands between.
    jump: bool,

    /// Every index an unconditional jump stands at between.
    jumps: BTreeSet<usize>,

    /// Some step between is entered from elsewhere.
    landing: bool,

    /// Some return stands between.
    ret: bool,

    /// Some jump table stands between.
    table: bool,

    /// Some stop stands between.
    trap: bool,
}

impl Crossed {
    /// How many kinds stand in the stretch.
    fn kinds(&self) -> usize {
        usize::from(self.call)
            + usize::from(self.conditional)
            + usize::from(self.jump)
            + usize::from(self.landing)
            + usize::from(self.ret)
            + usize::from(self.table)
            + usize::from(self.trap)
    }
}

/// Answers what stands in the stretch between two touches of one cell.
///
/// The four rows control never continues past are told apart by the schema
/// each carries and by the one name `Ret` needs, which is the same reading
/// [`onward`] performs — so a row added under one of those schemas is
/// counted here by the fact of its schema and never by a list.
fn crossed_by(between: Between<'_, '_>) -> Crossed {
    let Between {
        from,
        landings,
        steps,
        to,
        ..
    } = between;
    let mut held = Crossed::default();
    let mut conditionals = 0_usize;
    for at in from.saturating_add(1)..=to {
        if u32::try_from(at).is_ok_and(|index| landings.contains(&index)) {
            held.landing = true;
        }
        if at == to {
            continue;
        }
        let Some(step) = steps.get(at) else {
            continue;
        };
        if calls(step.opcode) {
            held.call = true;
            match step.landing {
                Some(record) => {
                    held.callees.insert(record);
                }
                None => held.call_unknown = true,
            }
        }
        if matches!(onward(step.opcode), Onward::Leaves) {
            if matches!(step.opcode, Opcode::Ret) {
                held.ret = true;
            }
            match step.opcode.operand_layout() {
                OperandLayout::Target => {
                    held.jump = true;
                    held.jumps.insert(at);
                }
                OperandLayout::Site => held.trap = true,
                OperandLayout::JumpTable => held.table = true,
                _ => (),
            }
            continue;
        }
        if reach(step.opcode).is_some()
            && step.landing != u32::try_from(at.saturating_add(1)).ok()
        {
            held.conditional = true;
            conditionals = conditionals.saturating_add(1);
            held.conditional_at = Some(at);
        }
    }
    if conditionals != 1 {
        held.conditional_at = None;
    }
    held
}

/// One crossed pair, and everything a tally of it needs.
struct Tallying<'a, 'b> {
    /// Every step index this body is entered at.
    ahead: &'a BTreeSet<u32>,

    /// The cell the pair reads twice.
    cell: Cell,

    /// What stands in the stretch.
    crossed: &'a Crossed,

    /// The running reading of this body.
    held: &'a mut Reached,

    /// The body's steps.
    steps: &'a [::polyasm_format::decode::Fields<'b>],

    /// Every displacement each record's own body touches.
    touched: &'a BTreeMap<u32, BTreeSet<i32>>,
}

/// Counts one crossed pair on the kind axis, the call axis and the hoisting
/// axis.
///
/// The kind axis is a partition and sums back to the crossed count, so a
/// pair counted under two kinds would break the denominator rather than
/// inflating a share.
fn tallied(tallying: Tallying<'_, '_>) {
    let Tallying {
        ahead,
        cell,
        crossed,
        held,
        steps,
        touched,
    } = tallying;
    match (crossed.kinds(), crossed) {
        (1, held_by) if held_by.call => {
            held.only_call = held.only_call.saturating_add(1);
        }
        (1, held_by) if held_by.conditional => {
            held.only_conditional = held.only_conditional.saturating_add(1);
        }
        (1, held_by) if held_by.jump => {
            held.only_jump = held.only_jump.saturating_add(1);
        }
        (1, held_by) if held_by.landing => {
            held.only_landing = held.only_landing.saturating_add(1);
        }
        (1, held_by) if held_by.ret => {
            held.only_ret = held.only_ret.saturating_add(1);
        }
        (1, held_by) if held_by.table => {
            held.only_table = held.only_table.saturating_add(1);
        }
        (1, held_by) if held_by.trap => {
            held.only_trap = held.only_trap.saturating_add(1);
        }
        _ => held.mixed = held.mixed.saturating_add(1),
    }
    held.has_conditional = held
        .has_conditional
        .saturating_add(u64::from(crossed.conditional));
    held.has_jump = held.has_jump.saturating_add(u64::from(crossed.jump));
    held.has_landing =
        held.has_landing.saturating_add(u64::from(crossed.landing));
    held.has_ret = held.has_ret.saturating_add(u64::from(crossed.ret));
    held.has_table = held.has_table.saturating_add(u64::from(crossed.table));
    held.has_trap = held.has_trap.saturating_add(u64::from(crossed.trap));
    if crossed.call {
        held.call_pairs = held.call_pairs.saturating_add(1);
        let reached = crossed.callees.iter().any(|record| {
            touched
                .get(record)
                .is_some_and(|held| held.contains(&cell.displacement))
        });
        held.call_unknown = held
            .call_unknown
            .saturating_add(u64::from(crossed.call_unknown));
        held.call_idle = held.call_idle.saturating_add(u64::from(
            !reached && !crossed.call_unknown,
        ));
    }
    let Some(at) = crossed.conditional_at else {
        return;
    };
    if crossed.kinds() != 1 || !crossed.conditional {
        return;
    }
    let Some(step) = steps.get(at) else {
        return;
    };
    let Some(landing) = step.landing.and_then(|to| usize::try_from(to).ok())
    else {
        return;
    };
    let both = reads_ahead(Ahead {
        cell,
        from: at.saturating_add(1),
        landings: ahead,
        steps,
    }) && reads_ahead(Ahead {
        cell,
        from: landing,
        landings: ahead,
        steps,
    });
    held.hoistable = held.hoistable.saturating_add(u64::from(both));
}

/// Answers whether one cell is read on the road out of one index before
/// anything on that road ends the reading.
///
/// Straight-line and stopping at the first fork, the first landing, the
/// first write of the cell and the first naming of the base, so a `true`
/// here is a read this road certainly reaches.
fn reads_ahead(ahead: Ahead<'_, '_>) -> bool {
    let Ahead {
        cell,
        from,
        landings,
        steps,
    } = ahead;
    for at in from..steps.len() {
        if u32::try_from(at).is_ok_and(|index| landings.contains(&index))
            && at != from
        {
            return false;
        }
        let Some(step) = steps.get(at) else {
            return false;
        };
        match touching(step) {
            Some(Touching::Read { cell: read, .. }) if read == cell => {
                return true;
            }
            Some(Touching::Written { cell: written, .. })
                if written == cell =>
            {
                return false;
            }
            Some(Touching::Written { .. }) => return false,
            Some(Touching::Read { .. }) | None => (),
        }
        if step.registers.iter().flatten().any(|named| *named == cell.base) {
            return false;
        }
        if forks(steps, at, false) {
            return false;
        }
    }
    false
}

/// One road out of one index, and the cell asked about along it.
struct Ahead<'a, 'b> {
    /// The cell the road is asked about.
    cell: Cell,

    /// The index the road starts at.
    from: usize,

    /// Every step index this body is entered at.
    landings: &'a BTreeSet<u32>,

    /// The body's steps.
    steps: &'a [::polyasm_format::decode::Fields<'b>],
}

/// Answers whether control can leave the step at one index for anywhere but
/// the step after it.
///
/// A call answers yes whatever it reaches, because a callee may write
/// anything the platform lets it write, which ends the window as surely as a
/// branch does.
fn forks(
    steps: &[::polyasm_format::decode::Fields<'_>],
    at: usize,
    threaded: bool,
) -> bool {
    let Some(step) = steps.get(at) else {
        return false;
    };
    if calls(step.opcode) {
        return true;
    }
    let next = u32::try_from(at.saturating_add(1)).ok();
    if matches!(onward(step.opcode), Onward::Leaves) {
        return !(threaded && step.landing == next && step.landing.is_some());
    }
    reach(step.opcode).is_some() && step.landing != next
}

/// Answers whether one step is an unconditional jump to the step standing
/// directly after it.
///
/// The one shape [`Roads::Threaded`] exempts, spelled once so the walk and
/// the count of them cannot part.
fn threads(steps: &[::polyasm_format::decode::Fields<'_>], at: usize) -> bool {
    let Some(step) = steps.get(at) else {
        return false;
    };
    matches!(step.opcode.operand_layout(), OperandLayout::Target)
        && step.landing == u32::try_from(at.saturating_add(1)).ok()
        && step.landing.is_some()
}

/// Answers every step index this body is entered at from somewhere other
/// than the step standing directly above it.
///
/// A landing named only by the step above it is entered on the one road that
/// already ran through it, so it is not a join. That is the whole of what
/// separates the two readings.
fn joined(
    steps: &[::polyasm_format::decode::Fields<'_>],
    roads: Roads,
) -> BTreeSet<u32> {
    let mut counted: BTreeMap<u32, u64> = BTreeMap::new();
    let mut held = BTreeSet::new();
    for (at, step) in steps.iter().enumerate() {
        let above = u32::try_from(at.saturating_add(1)).ok();
        for landing in step.landing.iter().chain(step.arms.iter().flatten()) {
            let roads_in = counted.entry(*landing).or_insert(0);
            *roads_in = roads_in.saturating_add(1);
            let elsewhere = match roads {
                Roads::Coarse => true,
                Roads::Single
                | Roads::Straight
                | Roads::Threaded => Some(*landing) != above,
            };
            if elsewhere {
                held.insert(*landing);
            }
        }
    }
    let Roads::Single = roads else {
        return held;
    };
    held.retain(|landing| {
        let above = usize::try_from(*landing)
            .ok()
            .and_then(|at| at.checked_sub(1))
            .and_then(|at| steps.get(at))
            .is_some_and(|step| {
                matches!(onward(step.opcode), Onward::Continues)
            });
        let named = counted.get(landing).copied().unwrap_or(0);
        named.saturating_add(u64::from(above)) > 1
    });
    held
}

/// Answers what one record's guest-memory steps reach.
///
/// The walk is straight-line and conservative in every direction it can be:
/// a pair is blocked by a control transfer, by a landing anywhere between, by
/// the base register being named between at all, and by any write of any
/// cell. Every one of those is an over-refusal — a pair this calls blocked
/// may still be forwardable — and none of them is an over-grant, which is the
/// only direction that would make a count a claim the image does not hold.
fn reached(walking: Walking<'_>) -> Reached {
    let Walking {
        program,
        record,
        roads,
        touched,
    } = walking;
    let mut held = Reached::default();
    let Some((_, body)) = program.body_of(record) else {
        return held;
    };
    let steps: Vec<_> = body
        .iter()
        .filter_map(|instruction| program.fields(instruction))
        .collect();
    let landings = joined(&steps, roads);
    held.landings = u64::try_from(landings.len()).unwrap_or(u64::MAX);

    let mut crossing: BTreeSet<usize> = BTreeSet::new();
    let mut named: BTreeMap<u32, u64> = BTreeMap::new();
    for step in &steps {
        for landing in step.landing.iter().chain(step.arms.iter().flatten()) {
            let count = named.entry(*landing).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    for at in 0..steps.len() {
        let Some(step) = steps.get(at) else {
            continue;
        };
        if !matches!(step.opcode.operand_layout(), OperandLayout::Target) {
            continue;
        }
        held.jumps = held.jumps.saturating_add(1);
        if !threads(&steps, at) {
            continue;
        }
        held.jumps_threading = held.jumps_threading.saturating_add(1);
        let alone = u32::try_from(at.saturating_add(1))
            .ok()
            .and_then(|landing| named.get(&landing).copied())
            == Some(1);
        held.jumps_threading_alone =
            held.jumps_threading_alone.saturating_add(u64::from(alone));
    }

    let mut seen: BTreeMap<Cell, usize> = BTreeMap::new();
    let mut cells: BTreeSet<Cell> = BTreeSet::new();
    for (at, step) in steps.iter().enumerate() {
        match reading(step.opcode) {
            Reading::Own => held.own = held.own.saturating_add(1),
            Reading::Absorbed(_) => {
                held.absorbed = held.absorbed.saturating_add(1);
            }
            Reading::Paired => held.paired = held.paired.saturating_add(1),
        }
        if reversed_form(step.opcode).is_some() {
            held.reversible = held.reversible.saturating_add(1);
        }
        if let Some(next) = steps.get(at.saturating_add(1)) {
            if stepped_form(Stepping {
                steps: step.opcode,
                carries: constant(step),
                branches: next.opcode,
                against: constant(next),
            })
            .is_some()
            {
                held.folded = held.folded.saturating_add(1);
            }
        }
        if let Some(names) = carried(step) {
            held.carried = held.carried.saturating_add(1);
            let adds = step.opcode == Opcode::Xadd64U32;
            held.carried_adds =
                held.carried_adds.saturating_add(u64::from(adds));
            let feeds = steps
                .get(at.saturating_add(1))
                .and_then(touching)
                .is_some_and(|touch| touch.cell().base == names.into);
            if feeds {
                held.carried_feeding =
                    held.carried_feeding.saturating_add(1);
                held.carried_adds_feeding = held
                    .carried_adds_feeding
                    .saturating_add(u64::from(adds));
            }
        }
        let Some(touch) = touching(step) else {
            continue;
        };
        let cell = touch.cell();
        cells.insert(cell);
        if matches!(cell.reaching(), Reaching::Frame) {
            held.frame_touches = held.frame_touches.saturating_add(1);
            match touch {
                Touching::Read { .. } => {
                    held.frame_reads = held.frame_reads.saturating_add(1);
                }
                Touching::Written { .. } => {
                    held.frame_writes = held.frame_writes.saturating_add(1);
                }
            }
        }
        match touch {
            Touching::Read { .. } => {
                held.reads = held.reads.saturating_add(1);
                if let Some(before) = seen.get(&cell) {
                    held.repeats = held.repeats.saturating_add(1);
                    match blocking(Between {
                        base: cell.base,
                        cell,
                        from: *before,
                        landings: &landings,
                        roads,
                        steps: &steps,
                        to: at,
                    }) {
                        Some(Blocked::Crossed) => {
                            held.repeats_crossed =
                                held.repeats_crossed.saturating_add(1);
                            let crossed = crossed_by(Between {
                                base: cell.base,
                                cell,
                                from: *before,
                                landings: &landings,
                                roads,
                                steps: &steps,
                                to: at,
                            });
                            for jump in &crossed.jumps {
                                crossing.insert(*jump);
                            }
                            tallied(Tallying {
                                ahead: &landings,
                                cell,
                                crossed: &crossed,
                                held: &mut held,
                                steps: &steps,
                                touched,
                            });
                        }
                        Some(Blocked::Rebased) => {
                            held.repeats_rebased =
                                held.repeats_rebased.saturating_add(1);
                        }
                        Some(Blocked::Stored) => {
                            held.repeats_stored =
                                held.repeats_stored.saturating_add(1);
                        }
                        Some(Blocked::Aliased) => {
                            held.repeats_aliased =
                                held.repeats_aliased.saturating_add(1);
                        }
                        None => {
                            let stored = matches!(
                                steps.get(*before).and_then(touching),
                                Some(Touching::Written { .. })
                            );
                            if stored {
                                held.repeats_from_store = held
                                    .repeats_from_store
                                    .saturating_add(1);
                            } else {
                                held.repeats_clear =
                                    held.repeats_clear.saturating_add(1);
                            }
                        }
                    }
                }
            }
            Touching::Written { .. } => {
                held.writes = held.writes.saturating_add(1);
                if let Some(before) = seen.get(&cell) {
                    let dead = matches!(
                        steps.get(*before).and_then(touching),
                        Some(Touching::Written { .. })
                    ) && blocking(Between {
                        base: cell.base,
                        cell,
                        from: *before,
                        landings: &landings,
                        roads,
                        steps: &steps,
                        to: at,
                    })
                    .is_none();
                    held.stores_touched =
                        held.stores_touched.saturating_add(1);
                    held.stores_dead =
                        held.stores_dead.saturating_add(u64::from(dead));
                }
            }
        }
        seen.insert(cell, at);
    }
    held.cells = u64::try_from(cells.len()).unwrap_or(u64::MAX);
    held.jumps_crossing = u64::try_from(crossing.len()).unwrap_or(u64::MAX);
    for at in &crossing {
        held.jumps_threading_crossing = held
            .jumps_threading_crossing
            .saturating_add(u64::from(threads(&steps, *at)));
    }
    held
}

/// Why two touches of one cell cannot be read as touching one value.
///
/// Named one by one and never summed into a `bool`, because the four are
/// four different repairs: a crossing is a control-flow question, a rebasing
/// is a register question, a store of the cell is the value itself changing,
/// and an aliasing store is the thing an alias analysis would answer.
enum Blocked {
    /// Some write of another cell stands between, and nothing here says the
    /// two cells are apart.
    Aliased,

    /// A control transfer or a landing stands between.
    Crossed,

    /// The base register is named between, so it may hold another number.
    Rebased,

    /// A write of that same cell stands between.
    Stored,
}

/// The stretch between two touches of one cell.
struct Between<'a, 'b> {
    /// The base register both touches address through.
    base: ::polyasm_format::register::Register,

    /// The cell both touches reach.
    cell: Cell,

    /// The index of the earlier touch.
    from: usize,

    /// Every step index this body is entered at, read the way `roads` says.
    landings: &'a BTreeSet<u32>,

    /// How the flow between the two touches is read.
    roads: Roads,

    /// The body's steps.
    steps: &'a [::polyasm_format::decode::Fields<'b>],

    /// The index of the later touch.
    to: usize,
}

/// Answers what stands between two touches of one cell, and nothing where
/// the stretch is clear.
fn blocking(between: Between<'_, '_>) -> Option<Blocked> {
    let Between {
        base,
        cell,
        from,
        landings,
        roads,
        steps,
        to,
    } = between;
    let mut crossed = false;
    let mut rebased = false;
    let mut stored = false;
    let mut aliased = false;
    for at in from.saturating_add(1)..=to {
        if u32::try_from(at).is_ok_and(|index| landings.contains(&index)) {
            crossed = true;
        }
        let Some(step) = steps.get(at) else {
            continue;
        };
        if at != to {
            let leaving = match roads {
                Roads::Coarse => {
                    reach(step.opcode).is_some() || calls(step.opcode)
                }
                Roads::Single | Roads::Straight => forks(steps, at, false),
                Roads::Threaded => forks(steps, at, true),
            };
            if leaving {
                crossed = true;
            }
            if step.registers.iter().flatten().any(|named| *named == base) {
                rebased = true;
            }
            if let Some(Touching::Written { cell: written, .. }) =
                touching(step)
            {
                if written == cell {
                    stored = true;
                } else {
                    aliased = true;
                }
            }
        }
    }
    crossed
        .then_some(Blocked::Crossed)
        .or_else(|| rebased.then_some(Blocked::Rebased))
        .or_else(|| stored.then_some(Blocked::Stored))
        .or_else(|| aliased.then_some(Blocked::Aliased))
}

/// Adds one body's reading into the running one.
///
/// Named field by field and never derived, so a count added to [`Reached`]
/// that nobody totalled is a compile error here rather than a control group
/// silently short by one axis.
fn absorb(into: &mut Reached, from: &Reached) {
    into.absorbed = into.absorbed.saturating_add(from.absorbed);
    into.carried = into.carried.saturating_add(from.carried);
    into.carried_adds = into.carried_adds.saturating_add(from.carried_adds);
    into.carried_adds_feeding = into
        .carried_adds_feeding
        .saturating_add(from.carried_adds_feeding);
    into.carried_feeding =
        into.carried_feeding.saturating_add(from.carried_feeding);
    into.cells = into.cells.saturating_add(from.cells);
    into.folded = into.folded.saturating_add(from.folded);
    into.landings = into.landings.saturating_add(from.landings);
    into.own = into.own.saturating_add(from.own);
    into.paired = into.paired.saturating_add(from.paired);
    into.frame_reads = into.frame_reads.saturating_add(from.frame_reads);
    into.frame_touches =
        into.frame_touches.saturating_add(from.frame_touches);
    into.frame_writes = into.frame_writes.saturating_add(from.frame_writes);
    into.reads = into.reads.saturating_add(from.reads);
    into.repeats = into.repeats.saturating_add(from.repeats);
    into.repeats_aliased =
        into.repeats_aliased.saturating_add(from.repeats_aliased);
    into.repeats_clear =
        into.repeats_clear.saturating_add(from.repeats_clear);
    into.repeats_crossed =
        into.repeats_crossed.saturating_add(from.repeats_crossed);
    into.repeats_from_store = into
        .repeats_from_store
        .saturating_add(from.repeats_from_store);
    into.repeats_rebased =
        into.repeats_rebased.saturating_add(from.repeats_rebased);
    into.repeats_stored =
        into.repeats_stored.saturating_add(from.repeats_stored);
    into.reversible = into.reversible.saturating_add(from.reversible);
    into.call_idle = into.call_idle.saturating_add(from.call_idle);
    into.call_pairs = into.call_pairs.saturating_add(from.call_pairs);
    into.call_unknown = into.call_unknown.saturating_add(from.call_unknown);
    into.jumps = into.jumps.saturating_add(from.jumps);
    into.jumps_crossing =
        into.jumps_crossing.saturating_add(from.jumps_crossing);
    into.jumps_threading =
        into.jumps_threading.saturating_add(from.jumps_threading);
    into.jumps_threading_alone = into
        .jumps_threading_alone
        .saturating_add(from.jumps_threading_alone);
    into.jumps_threading_crossing = into
        .jumps_threading_crossing
        .saturating_add(from.jumps_threading_crossing);
    into.has_conditional =
        into.has_conditional.saturating_add(from.has_conditional);
    into.has_jump = into.has_jump.saturating_add(from.has_jump);
    into.has_landing = into.has_landing.saturating_add(from.has_landing);
    into.has_ret = into.has_ret.saturating_add(from.has_ret);
    into.has_table = into.has_table.saturating_add(from.has_table);
    into.has_trap = into.has_trap.saturating_add(from.has_trap);
    into.hoistable = into.hoistable.saturating_add(from.hoistable);
    into.mixed = into.mixed.saturating_add(from.mixed);
    into.only_call = into.only_call.saturating_add(from.only_call);
    into.only_conditional =
        into.only_conditional.saturating_add(from.only_conditional);
    into.only_jump = into.only_jump.saturating_add(from.only_jump);
    into.only_landing = into.only_landing.saturating_add(from.only_landing);
    into.only_ret = into.only_ret.saturating_add(from.only_ret);
    into.only_table = into.only_table.saturating_add(from.only_table);
    into.only_trap = into.only_trap.saturating_add(from.only_trap);
    into.stores_dead = into.stores_dead.saturating_add(from.stores_dead);
    into.stores_touched =
        into.stores_touched.saturating_add(from.stores_touched);
    into.writes = into.writes.saturating_add(from.writes);
}

/// Writes one body's operand reading, every count beside its denominator.
fn rendered(
    held: &Reached,
    key: &str,
    into: &mut String,
) -> ::core::fmt::Result {
    writeln!(
        into,
        "reach\t{key}\treads\t{}\n\
         reach\t{key}\twrites\t{}\n\
         reach\t{key}\tframe_touches\t{}\n\
         reach\t{key}\tframe_reads\t{}\n\
         reach\t{key}\tframe_writes\t{}\n\
         reach\t{key}\tcells\t{}\n\
         reach\t{key}\trepeats\t{}\n\
         reach\t{key}\trepeats_clear\t{}\n\
         reach\t{key}\trepeats_from_store\t{}\n\
         reach\t{key}\trepeats_stored\t{}\n\
         reach\t{key}\trepeats_aliased\t{}\n\
         reach\t{key}\trepeats_rebased\t{}\n\
         reach\t{key}\trepeats_crossed\t{}\n\
         reach\t{key}\tonly_conditional\t{}\n\
         reach\t{key}\tonly_jump\t{}\n\
         reach\t{key}\tonly_call\t{}\n\
         reach\t{key}\tonly_ret\t{}\n\
         reach\t{key}\tonly_trap\t{}\n\
         reach\t{key}\tonly_table\t{}\n\
         reach\t{key}\tonly_landing\t{}\n\
         reach\t{key}\tmixed\t{}\n\
         reach\t{key}\tjumps\t{}\n\
         reach\t{key}\tjumps_threading\t{}\n\
         reach\t{key}\tjumps_threading_alone\t{}\n\
         reach\t{key}\tjumps_crossing\t{}\n\
         reach\t{key}\tjumps_threading_crossing\t{}\n\
         reach\t{key}\thas_conditional\t{}\n\
         reach\t{key}\thas_jump\t{}\n\
         reach\t{key}\thas_ret\t{}\n\
         reach\t{key}\thas_trap\t{}\n\
         reach\t{key}\thas_table\t{}\n\
         reach\t{key}\thas_landing\t{}\n\
         reach\t{key}\tcall_pairs\t{}\n\
         reach\t{key}\tcall_idle\t{}\n\
         reach\t{key}\tcall_unknown\t{}\n\
         reach\t{key}\thoistable\t{}\n\
         reach\t{key}\tstores_touched\t{}\n\
         reach\t{key}\tstores_dead\t{}\n\
         reach\t{key}\tcarried\t{}\n\
         reach\t{key}\tcarried_feeding\t{}\n\
         reach\t{key}\tcarried_adds\t{}\n\
         reach\t{key}\tcarried_adds_feeding\t{}\n\
         reach\t{key}\treversible\t{}\n\
         reach\t{key}\tfolded\t{}\n\
         reach\t{key}\tlandings\t{}\n\
         reach\t{key}\town\t{}\n\
         reach\t{key}\tabsorbed\t{}\n\
         reach\t{key}\tpaired\t{}",
        held.reads,
        held.writes,
        held.frame_touches,
        held.frame_reads,
        held.frame_writes,
        held.cells,
        held.repeats,
        held.repeats_clear,
        held.repeats_from_store,
        held.repeats_stored,
        held.repeats_aliased,
        held.repeats_rebased,
        held.repeats_crossed,
        held.only_conditional,
        held.only_jump,
        held.only_call,
        held.only_ret,
        held.only_trap,
        held.only_table,
        held.only_landing,
        held.mixed,
        held.jumps,
        held.jumps_threading,
        held.jumps_threading_alone,
        held.jumps_crossing,
        held.jumps_threading_crossing,
        held.has_conditional,
        held.has_jump,
        held.has_ret,
        held.has_trap,
        held.has_table,
        held.has_landing,
        held.call_pairs,
        held.call_idle,
        held.call_unknown,
        held.hoistable,
        held.stores_touched,
        held.stores_dead,
        held.carried,
        held.carried_feeding,
        held.carried_adds,
        held.carried_adds_feeding,
        held.reversible,
        held.folded,
        held.landings,
        held.own,
        held.absorbed,
        held.paired,
    )
}

#[test]
#[ignore = "reads an image and a body list named in the environment"]
fn the_named_bodies_are_counted_row_by_row() {
    let program = program(&named("POLY_BODY_CENSUS_IMAGE"));
    let wanted = named("POLY_BODY_CENSUS_BODIES");
    let whole = program.census();
    let touching_records = touched(&program);

    let mut summed: BTreeMap<Opcode, u64> = BTreeMap::new();
    let mut steps = 0_u64;
    let mut records = 0_u64;
    let mut control = Asked {
        asked: 0,
        empty: 0,
        reseated: 0,
        reseated_whole: 0,
        reseated_parted: 0,
        reseated_unknown: 0,
        restated: 0,
    };
    let mut reaching = Reached::default();
    let mut single = Reached::default();
    let mut straight = Reached::default();
    let mut threaded = Reached::default();
    for record in program.records().collect::<Vec<_>>() {
        let Some(census) = body_census(&program, record) else {
            continue;
        };
        steps = steps.saturating_add(census.steps());
        records = records.saturating_add(census.records());
        for (opcode, count) in census.rows() {
            let held = summed.entry(opcode).or_insert(0);
            *held = held.saturating_add(count);
        }
        let body = asked(&program, record);
        control.asked = control.asked.saturating_add(body.asked);
        control.empty = control.empty.saturating_add(body.empty);
        control.reseated = control.reseated.saturating_add(body.reseated);
        control.reseated_whole =
            control.reseated_whole.saturating_add(body.reseated_whole);
        control.reseated_parted =
            control.reseated_parted.saturating_add(body.reseated_parted);
        control.reseated_unknown =
            control.reseated_unknown.saturating_add(body.reseated_unknown);
        control.restated = control.restated.saturating_add(body.restated);
        absorb(
            &mut reaching,
            &reached(Walking {
                program: &program,
                record,
                roads: Roads::Coarse,
                touched: &touching_records,
            }),
        );
        absorb(
            &mut straight,
            &reached(Walking {
                program: &program,
                record,
                roads: Roads::Straight,
                touched: &touching_records,
            }),
        );
        absorb(
            &mut single,
            &reached(Walking {
                program: &program,
                record,
                roads: Roads::Single,
                touched: &touching_records,
            }),
        );
        absorb(
            &mut threaded,
            &reached(Walking {
                program: &program,
                record,
                roads: Roads::Threaded,
                touched: &touching_records,
            }),
        );
    }
    assert_eq!(
        steps,
        whole.steps(),
        "the per-body walk and the whole-image census disagree on steps",
    );
    assert_eq!(
        records,
        whole.records(),
        "the per-body walk and the whole-image census disagree on records",
    );
    assert_eq!(
        summed,
        whole.rows().collect::<BTreeMap<_, _>>(),
        "the per-body walk and the whole-image census disagree on rows",
    );

    let mut held = String::new();
    let mut written = writeln!(
        held,
        "image\tsteps\t\t{}\nimage\trecords\t\t{}\nimage\talphabet\t\t{}",
        whole.steps(),
        whole.records(),
        whole.rows().count(),
    );
    written = written.and(writeln!(
        held,
        "image\tidle\tEmpty\t{}\nimage\tidle\tRestated\t{}\nimage\tidle\t\
         Reseated\t{}\nimage\tidle\tasked\t{}",
        control.empty, control.restated, control.reseated, control.asked,
    ));
    assert_eq!(
        control.reseated,
        control
            .reseated_whole
            .saturating_add(control.reseated_parted)
            .saturating_add(control.reseated_unknown),
        "the kept arms do not partition the reseated steps",
    );
    written = written.and(writeln!(
        held,
        "image\tkept\tWhole\t{}\nimage\tkept\tParted\t{}\nimage\tkept\t\
         Unreached\t{}\nimage\tkept\tReseated\t{}",
        control.reseated_whole,
        control.reseated_parted,
        control.reseated_unknown,
        control.reseated,
    ));
    written = written.and(rendered(&reaching, "image", &mut held));
    written = written.and(rendered(&straight, "image-straight", &mut held));
    written = written.and(rendered(&single, "image-single", &mut held));
    written = written.and(rendered(&threaded, "image-threaded", &mut held));
    for opcode in [
        Opcode::XLoad32LeO32,
        Opcode::XStore32LeO32,
        Opcode::Xadd64U32,
    ] {
        written = written.and(writeln!(
            held,
            "row_form\t{opcode:?}\treversed\t{}\nrow_form\t{opcode:?}\t\
             reading\t{:?}",
            u8::from(reversed_form(opcode).is_some()),
            reading(opcode),
        ));
    }
    for (opcode, count) in whole.rows() {
        written =
            written.and(writeln!(held, "control\t{opcode:?}\t\t{count}"));
    }
    for record in program.records().collect::<Vec<_>>() {
        let Some((_, body)) = program.body_of(record) else {
            continue;
        };
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            let Some(Idle::Empty) = idle(&fields) else {
                continue;
            };
            written = written.and(writeln!(
                held,
                "empty\t{}\t{:?}\t{}",
                function.name, fields.opcode, fields.site,
            ));
        }
    }

    let mut slots: BTreeMap<i32, (u64, u64)> = BTreeMap::new();
    for record in program.records().collect::<Vec<_>>() {
        let Some((_, body)) = program.body_of(record) else {
            continue;
        };
        for instruction in body {
            let Some(fields) = program.fields(instruction) else {
                continue;
            };
            let Some(touch) = touching(&fields) else {
                continue;
            };
            let cell = touch.cell();
            let Reaching::Frame = cell.reaching() else {
                continue;
            };
            let counted = slots.entry(cell.displacement).or_insert((0, 0));
            match touch {
                Touching::Read { .. } => {
                    counted.0 = counted.0.saturating_add(1);
                }
                Touching::Written { .. } => {
                    counted.1 = counted.1.saturating_add(1);
                }
            }
        }
    }
    for (displacement, (reads, writes)) in &slots {
        written = written.and(writeln!(
            held,
            "slot\t{displacement}\t{reads}\t{writes}",
        ));
    }
    for key in wanted.split(',').filter(|key| !key.is_empty()) {
        let mut matched = 0_u64;
        for record in program.records().collect::<Vec<_>>() {
            let Some(function) = program.function_by_record(record) else {
                continue;
            };
            if !function.name.contains(key) {
                continue;
            }
            matched = matched.saturating_add(1);
            let Some(census) = body_census(&program, record) else {
                continue;
            };
            written = written.and(writeln!(
                held,
                "body\t{key}\tsteps\t{}\nbody\t{key}\talphabet\t{}\nbody\t\
                 {key}\tname\t{}",
                census.steps(),
                census.rows().count(),
                function.name,
            ));
            for (opcode, count) in census.rows() {
                written = written.and(writeln!(
                    held,
                    "row\t{key}\t{opcode:?}\t{count}",
                ));
            }
            for (pair, count) in census.transitions() {
                written = written.and(writeln!(
                    held,
                    "transition\t{key}\t{:?} {:?}\t{count}",
                    pair.lhs, pair.rhs,
                ));
            }
            let asked = asked(&program, record);
            written = written.and(writeln!(
                held,
                "idle\t{key}\tEmpty\t{}\nidle\t{key}\tRestated\t{}\nidle\t\
                 {key}\tReseated\t{}\nidle\t{key}\tasked\t{}",
                asked.empty, asked.restated, asked.reseated, asked.asked,
            ));
            written = written.and(rendered(
                &reached(Walking {
                    program: &program,
                    record,
                    roads: Roads::Coarse,
                    touched: &touching_records,
                }),
                key,
                &mut held,
            ));
            for roads in [Roads::Straight, Roads::Single, Roads::Threaded] {
                let walked = reached(Walking {
                    program: &program,
                    record,
                    roads,
                    touched: &touching_records,
                });
                let mut named = String::from(key);
                named.push('-');
                named.push_str(match roads {
                    Roads::Coarse => "coarse",
                    Roads::Single => "single",
                    Roads::Straight => "straight",
                    Roads::Threaded => "threaded",
                });
                written =
                    written.and(rendered(&walked, &named, &mut held));
            }
        }
        written = written.and(writeln!(held, "matched\t{key}\t\t{matched}"));
    }
    written.expect("the reading renders");
    fs::write(named("POLY_BODY_CENSUS_OUT"), held)
        .expect("the reading writes");
}
