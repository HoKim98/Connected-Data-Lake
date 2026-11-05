//! What one runtime module asks of the machine, and what emits for it.
//!
//! The runtime is one crate per concern and they meet only here. A machine is
//! where hardware dependency lives: it holds the file and the memory, it runs
//! a record, and **it is what emits actual machine code**. A
//! [`crate::backend::Backend`] walks PolyASM and directs the lowering, one
//! `emit_*` call per step, and stays hardware-neutral by leaving every
//! spelling to the machine; the machine turns each directive into
//! instructions this silicon runs.
//!
//! Emission and execution are named apart. A running guest's state (its memory,
//! its registers, entering a body and reaching the host) is
//! [`crate::environment::Environment`], and this trait is that trait plus
//! emission: `Machine: Environment`, in that direction. A backend that
//! interprets takes the supertrait and so holds no way to emit at all, and a
//! machine is written once rather than twice.
//!
//! `capabilities` is declared on the supertrait alone and inherited here.
//! Declaring it on both would leave every call site with two candidates and
//! no rule for choosing.
//!
//! This trait names no allocator: a machine is often hardware, and hardware
//! has no heap. Every answer is written into a caller's slice and its length
//! returned.

use ::alloc::{boxed::Box, vec};
use ::wasm_direct_core::error::{bail, error};

use crate::{
    Result, capability::Capabilities, environment::Environment,
    placement::Placed, portable::site::Site,
};
use ::polyasm_format::bank::Bank;
use ::polyasm_format::fault::Reason;
use ::polyasm_format::ir::{Program, Site as IrSite};
use ::polyasm_format::operands::OpCode;
use ::polyasm_format::register::{Register, RegisterSet};

/// A little-endian indexed read directly into the floating register bank.
///
/// The backend offers this only when an integer load is immediately
/// bitcast and its integer result is dead after that bitcast. All integer
/// registers keep their original values when the machine accepts the pair.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloatingIndexedLoad {
    pub into: Register,
    pub base: Register,
    pub index: Register,
    pub address_width: ::polyasm_format::width::Width,
    pub value_width: ::polyasm_format::width::Width,
    pub scale: u8,
    pub displacement: i32,
}

/// What a machine writes where a guard closed a site.
///
/// One argument in place of two numbers. The reason and the counter are both
/// `u32`, so a call that handed them over in the other order would type-check
/// and write a trap naming the wrong reason at the wrong place; named fields
/// keep each in its place.
///
/// The reason is a closed name because the code a guest reads was invented at
/// each site: this tree passed `0`, `1`, `3`, `7` and `9` from different
/// places and nothing said what any of them meant.
///
/// It is [`Reason`] rather than [`::polyasm_format::fault::Fault`]. `Fault`
/// says what a **row** stops on, and a guard closing a site is stopping where
/// no row is. A machine that holds a row's fault instead crosses by
/// [`::polyasm_format::fault::Fault::reason`], so every number comes from the
/// format.
///
/// The place is a [`Site`] rather than a bare counter. A `u32` here is an open
/// type: every number of that width is one of its values, so a bare counter
/// leaves the body it belongs to beside it at best, and a machine that names
/// both would hold a number and a guess. [`Site`] carries the body and the
/// instruction together and is what [`crate::plugin::Guard::stopped`] already
/// speaks, so the value a guard decided on is the value the machine is
/// handed, unchanged and whole.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Trapped {
    /// Why the guest is stopped, as the guest is shown it.
    pub reason: Reason,

    /// The place in the guest program the closed site sits at.
    pub site: Site,
}

/// What a machine writes where a call leaves it.
///
/// One argument in place of two. The record and the placement are unrelated
/// numbers, and a machine reading them apart would have nothing holding the
/// pair together: a forwarding implementation that handed them on in the
/// other order would still type-check wherever the placement is built
/// inline, and the crates that answer this trait each write that forwarding
/// once. Named fields keep the order by name.
///
/// The record is the body being entered, in the numbering
/// [`Emitter::open`] speaks.
///
/// The placement is a [`Placed`] rather than a machine index, for the reason
/// [`Emitter::emit_call_foreign`] states: "nowhere, stepped by the runtime" is
/// one of its answers, and a reserved index would only stand in for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Called {
    /// The record the call enters.
    pub record: u32,

    /// Where the placement put the machine that holds it.
    pub machine: Placed,
}

/// One landing in a record, named by the step that begins there.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Labeled {
    /// The step whose emitted instructions begin at this landing.
    pub step: u32,
}

/// One guest register a record offers a machine to hold, and what the record
/// does with it.
///
/// # Why a seat rather than a bit
///
/// A bit set states membership and nothing else. It leaves two things out,
/// and a machine pays for both.
///
/// The first is worth. A machine with fewer seats than the offer names drops
/// some, and a set leaves it guessing which ones are cheap: reading the bits
/// in register order seats `0xf8`, touched a hundred and twenty-six times, in
/// front of `0xf0`, touched nine hundred and fifteen, because thirty-one
/// comes after thirty. So the offer is a list, worth first, and a machine
/// that takes three takes the first three.
///
/// Worth is [`Seat::unwritten`] before it is [`Seat::touches`]. A cell
/// nothing writes costs one load at the record's opening and nothing else
/// ever; a cell the record writes owes a write-back at every landing and every
/// call it crosses, and a body carries far more of those than it carries
/// reads of any one cell. So a read-only cell touched two hundred and
/// thirty-four times is worth more than a written one touched three hundred
/// and thirty-eight, and sorting by the count alone would put
/// `Dlmalloc::free`'s two most-written cells in front of the one cell it
/// leaves unwritten.
///
/// The second is whether the record ever writes the register. A machine sees
/// only what is behind it, so a seat whose cell is written at some step is
/// dropped at every landing and read back at the next reader, which is one
/// load a landing. A register no step of the record writes owes none of
/// that: it is read once where the record opens and stands to the end. That
/// is a fact about the whole record and only a walk over the whole record
/// states it, which is why it travels here rather than being guessed at the
/// point of use.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    /// The guest register offered.
    pub register: Register,
    /// How many steps of the record read or write it.
    pub touches: u32,
    /// How many steps of the record write it, the opening and the ending
    /// aside.
    ///
    /// What a machine owes if it takes the seat and holds the register
    /// authoritative: one write-back per write, or one at the record's ending
    /// where [`Seat::crosses`] says every road observes the same value.
    pub writes: u32,
    /// Whether no step of the record writes it, the opening and the ending
    /// aside.
    ///
    /// Where this holds, the value read at the record's opening is the value
    /// every reader of it wants, on every road, to the end: no landing has to
    /// drop the seat and no reader has to read it back.
    ///
    /// The record's own frame rows stay out of the count. The one takes the
    /// frame before anything else runs and the other gives it back after
    /// everything has, so each stands off every road between two readers, and
    /// a machine that seats the register spells both against the register it
    /// already holds.
    pub unwritten: bool,
    /// Whether a landing or a call stands after the first write of it.
    ///
    /// Where this is false every write happens after the last point another
    /// road arrives at, so the whole debt is one write-back at the record's
    /// ending. Where it is true a machine that holds the register
    /// authoritative owes the cell at each of those points instead.
    pub crosses: bool,
}

/// What one record offers a machine to hold, worth first.
///
/// A slice rather than an array, because how many a record offers is the
/// walk's answer and how many a machine takes is the machine's, and each
/// keeps its own number.
#[derive(Copy, Clone, Debug)]
pub struct Residence<'a> {
    /// The registers offered, most touched first.
    pub seats: &'a [Seat],
}

/// One cell of a record's own frame that a host register stands for.
///
/// A frame cell is the one piece of a guest's linear memory whose every
/// reader and writer a walk names: the frame is opened by the record that
/// owns it, and an address formed from the stack pointer and a constant is
/// the only way into it. Where nothing derived from that pointer leaves the
/// record, the accesses named here are the only ones that reach the cell, and
/// a host register standing for it is read and written where memory would
/// have been.
///
/// The addresses are carried as the registers that form them rather than as a
/// number, because the machine sees a base register and a displacement while
/// it emits, and what it needs is to recognise the pair. `bases` is a bit set
/// over the integer file with bit `n` naming guest register `n`, and every
/// access to the cell carries one of them and this displacement.
///
/// The pair is a cross-check rather than the whole answer. A register that
/// addresses the cell at one step of a record addresses something else at
/// another, because a guest re-forms the address of its own local wherever it
/// reads one and the register it lands in is whichever one is free. Which
/// points reach the cell is what [`Emitter::at_cell`] carries, one point at a
/// time, and this pair is what a machine asks beside it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Promoted {
    /// The guest registers that address the cell.
    ///
    /// A [`RegisterSet`] rather than a bare word. A bare `u32` with "bit `n`
    /// names guest register `n`" written in prose beside it is one type among
    /// many that share its width: the same `u32` holds this set, the preserved
    /// bank below, a displacement, a byte count and a frame width, and every
    /// one of those would type-check where a set of registers is wanted.
    pub bases: RegisterSet,
    /// The displacement every access to the cell carries.
    pub displacement: i64,
    /// How far above the record's own stack pointer the cell begins.
    pub offset: i64,
    /// How many bytes of the cell the record reads and writes.
    pub bytes: u8,
    /// How wide the frame the cell sits in is.
    ///
    /// Carried beside the offset because the offset alone leaves open where
    /// the cell sits relative to the frame *pointer*, and everything a machine
    /// writes into a frame of its own accord it writes from that end. A
    /// machine that saves nothing there leaves it unread; one that saves
    /// there needs both numbers to tell its own storage from the guest's.
    pub frame: u32,
    /// The callee-saved bank the frame the cell sits in preserves.
    ///
    /// The same set [`Emitter::emit_frame_open`] is handed, named as one.
    /// Where a machine puts those registers is the machine's own layout,
    /// outside every walk, so the set travels down and the machine answers
    /// whether the cell clears it.
    ///
    /// It stands beside [`Promoted::frame`], and the two are a set of
    /// registers and a byte width. Named, each is written only where it
    /// belongs, and a call that fills one from the other stops at the build.
    pub saved: RegisterSet,
}

/// One cell of the guest register file whose value a host register already
/// holds.
///
/// The step directed last wrote this cell out of a host register it chose,
/// and the step directed next reads the same cell with nothing between them,
/// so the read is a load of an address whose contents are already in a
/// register.
///
/// # Why the bank travels with the register
///
/// **A guest register number names one cell per bank and the file holds three
/// runs of them.** A machine that lays the file out as one region per bank
/// reaches the integer cell of register `n` and the floating cell of register
/// `n` at two different addresses, and the two are deliberately unspellable
/// by one value there. A directive that named the number alone would put that
/// overlap back on the receiving side: the machine holds "the cell I stored
/// to last" and compares this against it, and a comparison that reads only
/// the number answers *equal* for a floating cell named against an integer
/// store. It would then read a host register holding an integer where the
/// guest asked for a float, at every step of a body that mixes the banks, and
/// nothing would stop.
///
/// The machine knows which cell it wrote, and what it needs to know is which
/// cell the step directed *next* reads, which is the walk's fact alone, so
/// the walk supplies that half.
///
/// # What stays outside
///
/// No width, and no host register. How wide the value is and which host
/// register holds it are both the machine's own answers — it chose the
/// register and it wrote the bytes — and a second statement of either here
/// would be a number the machine has to agree with rather than one it needs.
///
/// No address either, for the reason [`Promoted`] carries base registers
/// rather than a number: a machine sees registers while it emits, and the
/// register file is the one region whose cells a walk names without an
/// address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Forwarded {
    /// Which of the three runs of the file the cell sits in.
    pub bank: Bank,

    /// The guest register whose cell of that bank the value belongs to.
    pub register: Register,
}

/// How far one forwarding permission reaches.
///
/// **The lifetime of one window, said as a value.** [`Forwarded`] names
/// *which* cell a host register already holds; nothing in it says how long
/// that stays true, and the terms of the directive that carries it said
/// only "the step directed last wrote it, the step directed next reads it".
/// That sentence is a lifetime of exactly one step, and it lived in prose.
///
/// # Why a type rather than prose
///
/// A machine widening the window and a walk widening the window are two
/// sides that each hold their own answer. The machine keeps one field; to
/// let a permission outlive the step it was said at, the machine gains a
/// second thing beside that field ("and it still stands") and the walk
/// gains the matching one. Two answers to one question are two `bool`s that
/// part in silence: the machine reads a host register the walk has stopped
/// promising, and the guest runs and answers the wrong number. It is the
/// shape [`Reach`] closes for the row that branches and writes, and it is
/// closed here the same way.
///
/// A closed answer says it instead. A machine that matches this names both
/// arms or the build stops, so a machine that understands adjacency alone
/// meets a widened permission by name and handles both halves.
///
/// # What the walk owes, per arm
///
/// Both arms owe what the directive's own terms list: the cell was
/// written by the step directed last, it is read by a step directed after,
/// nothing between hands the file to somebody else, and no landing stands
/// between. [`Self::UntilCarrierWritten`] owes all of that over *every* step
/// it spans rather than over one pair, which is the whole of the difference.
///
/// [`Reach`]: ::polyasm_format::transfer::Reach
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The permission reaches the step directed next and ends there,
    /// whatever that step does.
    ///
    /// Nothing the machine emits shortens it, because nothing stands between
    /// the write and the read, and nothing lengthens it either. This is the
    /// directive's plain meaning.
    ThroughNextStep,

    /// The permission reaches every step directed after it and ends at the
    /// first one that overwrites what it rests on.
    ///
    /// What it rests on is two things and [`Overwritten`] names both: the
    /// host register the machine chose to write the cell out of, and the cell
    /// itself. Both are writes the machine emits, so the machine sees the end
    /// of the window by itself, which is the point, since the walk names only
    /// the steps it has reached.
    UntilCarrierWritten,

    /// The permission rests on the cell alone, because no step wrote it and
    /// no host register carries it.
    ///
    /// **The arm for a value that arrives by being loaded.** Both arms above
    /// name a window opened by a *write*: some step computed the value, the
    /// machine chose a host register to write it out of, and the permission
    /// is to read that register instead of the cell. A run of the guest's
    /// allocator looks different. Nine hundred and forty-five cells of
    /// `malloc` and two hundred and sixty-five of `free` are read with no
    /// step of their record writing them first (they arrive in the file and
    /// are loaded), and the machine writes several of them back with
    /// `subq $imm,disp(%rdi)`, straight into memory, choosing no host register
    /// at all.
    ///
    /// Such a cell has a [`Forwarded`] (it names a bank and a register, and
    /// both stand without a writer), and it has no carrier. So this arm is the
    /// one that names a permission over it, and it is what closes windows
    /// over those twelve hundred cells: the value stays in place, and the
    /// permission has a sentence for a value that arrives unwritten.
    ///
    /// # What this arm buys, and the one place it differs
    ///
    /// [`Overwritten`] names two writes, and this is the one arm that tells
    /// them apart to any effect. Under [`Standing::UntilCarrierWritten`] a
    /// write of the carrier and a write of the cell both end the window, so a
    /// machine acts the same on either. Here they part: **with no carrier, a
    /// carrier write leaves the window standing**, and only a write of the
    /// cell itself, or [`Overwritten::Parted`], which is every flow ending,
    /// ends it.
    ///
    /// That is also why this arm needs no new word for the register-less
    /// write. A `subq $imm,disp(%rdi)` writes the cell and names no carrier,
    /// which is [`Overwritten::Cell`] exactly as it already stands; the arm
    /// that makes `Cell` and `Carrier` two answers rather than one is this
    /// one.
    UntilCellWritten,
}

/// What ended the window at the step a machine has just emitted, asked of a
/// permission it is still holding.
///
/// [`None`] is *nothing ended it*, which is the common step, and every arm
/// here is an ending. [`Overwritten::Parted`] is the one ending that is a
/// flow rather than a write, and it is here rather than being a second
/// [`Option`] because a machine holding two absences would say which of them
/// it means at every site.
///
/// The two writes are apart because they end the window for two different
/// reasons
/// and a machine that held one name for both would answer the wrong one of
/// them. Overwriting the carrier destroys the *value*; overwriting the cell
/// out of some other register leaves the carrier intact and makes it *stale*.
/// A machine that only watched the carrier would forward a value the file has
/// since moved past.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Overwritten {
    /// The host register the forwarded value sits in.
    Carrier,

    /// The cell of the guest file the forwarded value belongs to.
    Cell,

    /// Neither, and the window ended all the same.
    ///
    /// **The arm for every ending other than a write.** A machine walking the
    /// bytes it emitted sees endings beyond the two writes these terms name:
    /// control arriving from somewhere else, control leaving, a call that
    /// writes anything a callee writes, a return, a stop, a body boundary,
    /// and a spelling the reader fails to read back. Seven of ten endings on
    /// the host machine are one of those.
    ///
    /// [`None`] says **nothing was written**, which is true of those seven and
    /// leaves out what they say. `stands` answers [`Worth::Taken`] for a
    /// `None` at the step directed next, so a machine that handed one of those
    /// endings over as `None` would be handed back a permission over a value
    /// that has stopped standing. This arm carries them, so the type
    /// itself states that those seven end a window, and no call site keeps a
    /// second statement of it.
    ///
    /// Named as the absence of a write rather than by any of the seven,
    /// because what these terms do with them is one thing and there is no
    /// reading here that would tell them apart. The machine that has the
    /// seven keeps them; this is the word it hands over.
    Parted,
}

/// How far past the step that wrote a cell the step now asking stands.
///
/// **The distance, said once and inside the terms.** A machine keeping a
/// count of its own beside [`Forwarding::stands`] holds a second rule: the
/// walk names a pair of *positions* and the machine measures a pair of its
/// own *emissions*, and the two numberings part the moment a step stands
/// between them that writes no cell of the file. The parting is silent and it
/// is paid for at every rotation — the read the walk named is answered out of
/// memory while the permission it was named for is still standing.
///
/// A closed pair rather than a count, because the one distinction the
/// terms draw is this: the step directed next, and everything further
/// along.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reaching {
    /// The step directed immediately after the one that wrote the cell.
    Next,

    /// A step further along than that one.
    Beyond,
}

/// Why the step being asked about was handed a permission at all.
///
/// **The half beside the lifetime.** [`Standing`] answers *how long a
/// permission stands*. A run of steps that one written cell reaches across is
/// named at every position of the run, and only the last position of it reads
/// the cell back; every other position is carried past. A permission taken
/// where nothing reads the cell buys no memory read at all, and holds the
/// carrier for a read that belongs to another step.
///
/// So *the permission still stands* and *taking it here is a gain* are two
/// questions, and terms answering only the first hand a machine one
/// answer for both. That is how forwarding **more** costs more: a walk that
/// names a run names every step of it, and a machine holding one answer takes
/// every one of them.
///
/// This is the statement the two are told apart by, and it is asked of the
/// same [`Forwarding::stands`] the lifetime is asked of, so a machine answers
/// both questions in one call or neither.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Serving {
    /// The step reads the cell back. The permission exists for this step, and
    /// taking it here spends the file read the walk named it to close.
    Reader,

    /// The run reaches across this step and this step reads nothing of the
    /// cell. The permission is carried past it and belongs to a later step.
    Crossed,
}

/// What one step is to do with a permission it was directed.
///
/// A closed pair rather than a `bool`, for the reason [`Overwritten`] is two
/// arms: a site holding a `bool` beside these would be holding the question a
/// second time, and the two spellings would part.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Worth {
    /// Read the cell out of the host register the permission names.
    Taken,

    /// Read it out of the file. Always right, at the cost of the reload,
    /// which is what makes a machine answering this correct before it has
    /// learned to widen anything.
    Declined,
}

/// Everything one step knows when it asks what to do with a permission.
///
/// Named fields rather than a positional list: [`Reaching`] and [`Serving`]
/// are both closed pairs of two arms, so a positional call with the two the
/// other way round would be a call the compiler takes and the guest pays for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// How far past the write the step asking stands.
    pub reaching: Reaching,

    /// Why the step asking holds the permission.
    pub serving: Serving,

    /// What the step just emitted wrote of what the permission rests on, and
    /// [`None`] where it wrote neither of the two.
    pub overwritten: Option<Overwritten>,
}

/// One cell a host register holds, and how long it holds it for.
///
/// The pair is one value because the two halves are one permission. Held
/// apart — a cell in the machine's field and a lifetime anywhere else — they
/// are the two answers [`Standing`] exists to stop from parting.
///
/// [`Forwarded`] stays exactly as it is: a step that writes a cell names a
/// cell, and how long anybody reads it back is a fact of later steps. So what
/// computes the cell keeps answering [`Forwarded`], and what gives the
/// permission answers this.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Forwarding {
    /// The cell of the guest register file whose value is already in a host
    /// register.
    pub cell: Forwarded,

    /// How far the permission to read it out of that register reaches.
    pub standing: Standing,
}

impl Forwarding {
    /// Answers what the step asking is to do with the permission.
    ///
    /// **The one statement, and the only place any rule about this permission
    /// lives.** A machine asks this and holds nothing of its own (the
    /// lifetime, the distance and whether the taking pays all live here), so
    /// a machine and a walk believe one of everything: there is one to
    /// believe.
    ///
    /// # What each arm of the answer rests on
    ///
    /// * **A step the run merely crosses declines**, whatever else is true of
    ///   it. It reads nothing of the cell, so the taking has no file read to
    ///   close, and all taking would buy is a carrier held for somebody else's
    ///   read. This is the arm [`Serving`] exists for and the arm the lifetime
    ///   alone leaves out.
    /// * **A write of either thing the permission rests on declines it**,
    ///   because [`Overwritten`] names the two and both end the window.
    /// * **The step directed next takes it whatever arm of [`Standing`] it
    ///   carries.** The directive's own terms always reach that step, so it is
    ///   the baseline rather than the widening, and it takes it plainly.
    /// * **Further along than that is the widening**, and there the two arms of
    ///   [`Standing`] part: that is the whole of the difference between them
    ///   and the only place it shows.
    ///
    /// Written as one walk over the closed product of the four, so an arm
    /// added to any of them is named here by the compiler rather than falling
    /// to a wildcard that would have granted a permission.
    #[inline]
    #[must_use]
    pub const fn stands(&self, asked: Asked) -> Worth {
        match (
            asked.serving,
            asked.overwritten,
            asked.reaching,
            self.standing,
        ) {
            (Serving::Crossed, _, _, _) => Worth::Declined,
            (
                Serving::Reader,
                Some(Overwritten::Carrier),
                _,
                Standing::UntilCellWritten,
            ) => Worth::Taken,
            (Serving::Reader, Some(_), _, _) => Worth::Declined,
            (Serving::Reader, None, Reaching::Next, _) => Worth::Taken,
            (
                Serving::Reader,
                None,
                Reaching::Beyond,
                Standing::ThroughNextStep,
            ) => Worth::Declined,
            (
                Serving::Reader,
                None,
                Reaching::Beyond,
                Standing::UntilCarrierWritten | Standing::UntilCellWritten,
            ) => Worth::Taken,
        }
    }

    /// Answers whether taking the permission at the step asking is a gain.
    ///
    /// The reading of [`Self::stands`] that holds the lifetime still and asks
    /// only the half [`Serving`] added, so a consumer weighing the taking
    /// weighs it against the lifetime it asked about.
    ///
    /// Derived rather than stated beside the statement, for the reason
    /// [`Reach`]'s readings are derived: two spellings of one rule part
    /// exactly the way two `bool`s do.
    ///
    /// [`Reach`]: ::polyasm_format::transfer::Reach
    #[inline]
    #[must_use]
    pub const fn worth(&self, serving: Serving) -> Worth {
        self.stands(Asked {
            reaching: Reaching::Next,
            serving,
            overwritten: None,
        })
    }

    /// Answers whether the permission still stands once the step directed
    /// next has been emitted and has written what is named.
    ///
    /// The reading a machine asks where the read stands further along than
    /// the step directed next, which is the one place the two arms of
    /// [`Standing`] answer differently.
    ///
    /// [`Standing::ThroughNextStep`] answers false whatever was written,
    /// because the window it names is that step and no more. False is always
    /// right, at the cost of the reload, which is what makes a machine that
    /// answers this correct before it has learned to widen anything.
    #[inline]
    #[must_use]
    pub const fn stands_after(&self, overwritten: Option<Overwritten>) -> bool {
        matches!(
            self.stands(Asked {
                reaching: Reaching::Beyond,
                serving: Serving::Reader,
                overwritten,
            }),
            Worth::Taken
        )
    }

    /// Answers whether the permission reaches past the step directed next.
    ///
    /// Derived from [`Self::stands_after`] rather than stated beside it, for
    /// the reason [`Reach`]'s two readings are derived from it: a consumer
    /// with one question asks the reading it knows, and two statements of one
    /// lifetime part exactly the way two `bool`s do.
    ///
    /// [`Reach`]: ::polyasm_format::transfer::Reach
    #[inline]
    #[must_use]
    pub const fn outlives_one_step(&self) -> bool {
        self.stands_after(None)
    }
}

/// What stands in the bits of a guest cell above the value written into it.
///
/// **The invariant that was nowhere written.** A guest integer cell is a
/// machine word and a thirty-two-bit value fills half of it. Every emission
/// in this tree stores such a value with a widening write, so the upper half
/// stands at zero — and that is a *convention of the emitters*, held in no
/// type, checked by nothing, and relied on by every reader of a cell.
///
/// A read-modify-write of the low half alone is the same arithmetic in a
/// third of the bytes, and it is right exactly where the upper half already
/// holds zero. A word for that is what lets a machine fold the three
/// instructions into one on a stated correctness fact, rather than trading
/// an unstated one for a speed it measures, which is the shape a silent
/// miscompile takes.
///
/// Two arms rather than a `bool`, for the reason [`Overwritten`] has three:
/// the interesting half carries what a reader acts on, and a `bool` named
/// `zero_extended` answers `false` both for *the bits are the cell's own* and
/// for *nobody asked*.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Seated {
    /// Every bit above the value stands at zero.
    Cleared,

    /// The bits above the value are whatever stood there before.
    Kept,
}

/// One cell, and the two writes a fold would put in each other's place.
///
/// Three readings, because the question is whether the cell a reader observes
/// comes out the same, while the two rows themselves disagree (which is the
/// whole point of folding one into the other). That needs what stood there
/// **before** the write, and a caller holding only the two rows would guess
/// it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Seating {
    /// What stood above the value in this cell before the write.
    ///
    /// The invariant itself, handed over as a value. A machine short of the
    /// answer says [`Seated::Kept`], which is the safe answer and costs the
    /// fold.
    pub before: Seated,

    /// What the row that would replace it leaves above the value.
    pub folded: Seated,

    /// What the row standing there leaves above the value.
    pub standing: Seated,
}

/// Whether a fold leaves the cell a reader observes unchanged.
///
/// A closed pair rather than a `bool`, so a site that reads it says which of
/// the two it meant, and a third answer added later reaches every caller by
/// name.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kept {
    /// The two writes leave different cells behind.
    Parted,

    /// The two writes leave one cell behind, so the fold is invisible to
    /// every reader of it.
    Whole,
}

/// Answers whether replacing one write with another leaves the same cell.
///
/// **The handle a machine calls before it folds a load, an arithmetic step
/// and a widening store into one read-modify-write.**
///
/// Written as one walk over the closed product of the three, so an arm added
/// to [`Seated`] is named here by the compiler rather than falling to a
/// wildcard that would have granted a fold.
///
/// The arm that pays: a cell whose upper half already stood at zero, written
/// once by a row that clears it and once by a row that keeps it, comes out
/// holding zeroes either way. Every other disagreement between the two rows
/// parts the cell, and the same fold over a cell whose upper half held
/// anything is stopped, which is the difference a byte-for-byte comparison
/// of the two encodings misses and this states.
#[inline]
#[must_use]
pub const fn kept(seating: Seating) -> Kept {
    let Seating {
        before,
        folded,
        standing,
    } = seating;
    match (before, standing, folded) {
        (_, Seated::Cleared, Seated::Cleared) => Kept::Whole,
        (_, Seated::Kept, Seated::Kept) => Kept::Whole,
        (Seated::Cleared, Seated::Cleared, Seated::Kept) => Kept::Whole,
        (Seated::Cleared, Seated::Kept, Seated::Cleared) => Kept::Whole,
        (Seated::Kept, Seated::Cleared, Seated::Kept) => Kept::Parted,
        (Seated::Kept, Seated::Kept, Seated::Cleared) => Kept::Parted,
    }
}

/// One step's whole question about the forwarding permission standing at it.
///
/// Where the value of one guest file cell actually lives.
///
/// **The direction beyond [`Forwarding`].** A [`Forwarding`] says the cell is
/// authoritative and a host register mirrors it: every arm of [`Standing`] is
/// the lifetime of that mirror, and every ending is a write that makes the
/// mirror stale. Housing a cell in a register for a whole body is the
/// *opposite* arrangement (the register is authoritative and the **cell** is
/// the stale one), and every arm of a lifetime states the first arrangement
/// alone. A `Standing` arm meaning "for the whole body" would make
/// [`Forwarding::stands`] answer [`Worth::Taken`] to a reader while the cell
/// holds a number nobody wrote back, with nothing below emitting the write.
/// So this is a value beside [`Forwarding`] rather than an arm inside it.
///
/// [`Promoted`] differs from this as well: it names a cell of guest *memory*,
/// found by a base register and a displacement. This names a cell of the
/// guest *register file* (the thing `0xf0(%rdi)` is), where the four hot
/// bodies read the stack pointer one thousand nine hundred and ninety-nine
/// times against eight writes, and this value is the one that says that
/// register should simply live in a register.
///
/// # The third arm, and why it is a presence
///
/// A row that writes the cell without choosing any host register — every
/// `Xacc*` and `Xand*`, which read-modify-write the cell in place — leaves no
/// carrier at all. A walk without this variant sees that as [`None`] where a
/// permission would be, and `None` also means *a permission ended here*. The
/// two are different facts and a machine acting on the collapse pays for it:
/// the narrow rows measure four thousand one hundred and sixty fewer
/// instructions and **six hundred and sixty-three more file reads**, because
/// the next reader has no carrier to be offered and nothing says so.
/// [`Home::CellAlone`] is that statement, and it is a presence.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Home {
    /// Nothing carries the cell. A reader reads memory, and that is the row's
    /// own doing rather than a permission having ended.
    CellAlone,

    /// The cell is authoritative and a host register mirrors it.
    ///
    /// The arrangement [`Forwarding`] states the lifetime of. A reader is
    /// served from either, and losing the register costs a reload while the
    /// answer stays right.
    CellMirrored,

    /// A host register is authoritative and the cell is stale.
    ///
    /// The cell stays unread until the register is written back, which is
    /// what [`Settled::EndedOwing`] exists to say.
    Register,
}

/// What reaches a housed cell and forces the question to be asked again.
///
/// Three, and a different three from [`Overwritten`]'s, because a residence
/// ends differently from a window. A window rests on a carrier and on the
/// cell, so a write to either ends it. A residence has already taken the cell
/// out of play; what ends it is anything that reads the cell **behind the
/// machine's back**.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Leaving {
    /// Control moves to another step of **this same record**.
    ///
    /// **The arm that costs nothing.** A jump, a branch or a table arm that
    /// lands inside the record it left keeps the seat: the same allocation
    /// stands on both paths, so the register still holds the cell on the
    /// other side and there is no debt to pay. This is the only [`Leaving`]
    /// arm [`housed`] answers [`Settled::Stands`] for, and it keeps the cost
    /// of seating off every transfer that stays inside the record.
    ///
    /// Without it, sixty-four transfer rows — `Jump`, `BrTable32` and the
    /// sixty-two `BrIf*` — were read as [`Leaving::Flow`] and every one of
    /// them was paid for. Seating seven cells was measured at two thousand
    /// three hundred and fifty fewer file touches and **one thousand one
    /// hundred and forty more instructions**, with the object grown past the
    /// unseated arm, because `malloc`'s three hundred and eighteen `Jump`s
    /// and hundred and thirty `BrIf`s each wrote back every seat standing at
    /// them.
    ///
    /// It is a [`Leaving`] arm rather than an absence because the question is
    /// still asked here (a machine must know it reached a transfer), and
    /// answering [`None`] would say *nothing happened*, which is what a step
    /// other than a transfer says.
    Landing,

    /// Control leaves the record: a call, a return, a stop, a landing
    /// arrived at from somewhere else.
    ///
    /// Distinct from [`Leaving::Landing`] because the seat ends here: a
    /// callee writes any cell the caller's allocation stands on, and a
    /// landing reached from outside carries an allocation another walk
    /// chose. Keeping the two apart keeps the cost of seating at the
    /// transfers that need it.
    Flow,

    /// The file is reached at a name this walk leaves unresolved, so the
    /// machine treats the housed cell as the one being named.
    Indirect,

    /// The body ends.
    Body,
}

/// What one guest cell needs emitted once something reaches it.
///
/// Three arms rather than a `bool`, for [`Overwritten`]'s reason: *nothing to
/// do* and *the residence ended and the cell is already right* are the same
/// instruction count and two different facts, and a machine holding one
/// answer for both would lose which it meant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Settled {
    /// The value stands where it stood. Nothing is emitted.
    Stands,

    /// The arrangement ended and the cell already holds the value.
    Ended,

    /// The arrangement ended and the cell holds a stale value.
    ///
    /// **The arm the whole value exists for.** The machine owes a write of
    /// the register back into the cell before anything reads it, and a
    /// machine that answered [`Settled::Ended`] here would emit nothing and
    /// let the next reader read a number nobody wrote.
    EndedOwing,

    /// The arrangement ended, the cell holds a stale value, and every reader
    /// the leaving hands the file to names other cells.
    ///
    /// Nothing is emitted, which is [`Settled::Ended`]'s instruction count
    /// with a different fact: there the cell is right and here it is stale
    /// and unread. They are two arms for the reason the three above are
    /// three: a machine holding one answer for both would lose which it
    /// meant, and the difference is exactly what a later reader of the file,
    /// a debugger or a handoff to an interpreter, would see.
    ///
    /// [`owed`] is the only call that answers this, and it answers it where
    /// [`housed`] answers [`Settled::EndedOwing`] over a cell outside the
    /// reader's reach.
    EndedUnread,
}

/// One housed cell, and what reached it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Housing {
    /// Where the value lives before the thing that reached it.
    pub home: Home,

    /// What reached the cell, absent where nothing did.
    pub leaving: Option<Leaving>,
}

/// Answers what a machine owes once something reaches a housed cell.
///
/// Written as one walk over the closed product of the two, so an arm added to
/// either is named here by the compiler rather than falling to a wildcard
/// that would have let a stale cell be read.
#[inline]
#[must_use]
pub const fn housed(housing: Housing) -> Settled {
    let Housing { home, leaving } = housing;
    match (home, leaving) {
        (Home::CellAlone | Home::CellMirrored | Home::Register, None) => {
            Settled::Stands
        }
        (
            Home::CellAlone | Home::CellMirrored | Home::Register,
            Some(Leaving::Landing),
        ) => Settled::Stands,
        (
            Home::CellAlone | Home::CellMirrored,
            Some(Leaving::Flow | Leaving::Indirect | Leaving::Body),
        ) => Settled::Ended,
        (
            Home::Register,
            Some(Leaving::Flow | Leaving::Indirect | Leaving::Body),
        ) => Settled::EndedOwing,
    }
}

/// How far into the guest register file the reader one leaving hands the file
/// to reaches.
///
/// **What [`Leaving`] states about a departure, and this states about what
/// receives it.** [`Leaving::Flow`] is one name over two readers: a call,
/// where the reader is the callee and reads the registers its own
/// declaration occupies, and a return, where the reader is the caller and
/// reads the registers the record's answer occupies. Each reader names part
/// of the file, while [`housed`] pays as though both named all of it: one
/// write-back per housed seat at every one of them.
///
/// The format already answers both bounds, and this reads them. A call's is
/// what [`::polyasm_format::answer::declared`] and
/// [`::polyasm_format::answer::occupied`] count over the callee's parameters,
/// inside the [`INTEGER_ARGUMENT_REGISTERS`] a call places arguments in; a
/// return's is what [`::polyasm_format::answer::answered`] counts over the
/// record's returns, which already answers `Some(0)` for a body that returns
/// nothing and `None` where the declaration is one this format states no
/// count for. That `None` is [`Reader::Whole`], distinct from a zero.
///
/// # The cells this was written for
///
/// Seven cells of the standing bench image are read at `(%rdi)` and each is
/// [`Seat::crosses`]: `0x10`, `0x18`, `0x20`, `0x28`, `0x30`, `0x38` and
/// `0xe8`. A file cell's displacement is its register's number times
/// [`::polyasm_format::consts::STACK_SLOT_BYTES`], which the stack pointer
/// fixes: [`::polyasm_format::consts::STACK_POINTER`] is `R30` and the four
/// hot bodies read it at `0xf0`. So the six low ones are `R2` through `R7`,
/// every one of them inside the [`INTEGER_ARGUMENT_REGISTERS`] a call places
/// arguments in, and the seventh is `R29`, inside the bank
/// [`::polyasm_format::saved::naming`] carves out of the file's upper half,
/// where the promise a caller collects is the callee's own frame-save word
/// rather than the caller's write-back.
///
/// A call of two arguments therefore names `R0` and `R1` and no more, and a
/// seat holding `R5` across it would owe a write-back to a reader the format
/// says is absent.
///
/// [`INTEGER_ARGUMENT_REGISTERS`]:
///     ::polyasm_format::consts::INTEGER_ARGUMENT_REGISTERS
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reader {
    /// The reader names no register of the file at all.
    ///
    /// A call that takes no argument and a return that carries no answer. It
    /// is a presence rather than an absence, for [`Home::CellAlone`]'s
    /// reason: *this reader reads nothing* and *this walk leaves what it
    /// reads unbounded* are different facts, and a machine acting on the
    /// second as though it were the first reads a stale cell.
    Nothing,

    /// The reader names the file up to and including this register.
    ///
    /// The last register the reader's own declaration occupies. A cell above
    /// it is one every road out of this leaving leaves unnamed.
    Upto(Register),

    /// The reader is one this walk leaves unbounded.
    ///
    /// Every [`Leaving::Indirect`], and every declaration the format states
    /// no register count for. The debt stands whole here, for all three.
    Whole,
}

/// One housed cell, what reached it, and how far that reader reaches.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Owed {
    /// The guest register whose cell the question is about.
    pub cell: Register,

    /// Where the value lives, and what reached it.
    pub housing: Housing,

    /// How far the reader the leaving hands the file to reaches.
    pub reader: Reader,
}

/// Answers what a machine owes once something reaches a housed cell, given
/// what the thing that reached it reads.
///
/// **[`housed`] narrowed by the one fact it lacks.** Every answer but
/// [`Settled::EndedOwing`] is [`housed`]'s unchanged: a residence that stands
/// stands, and a cell that already holds its value already holds it whoever
/// is reading. The debt is the only answer a bound takes away, and it takes
/// it away exactly where the reader's own declaration stops below the cell.
///
/// It is a call beside [`housed`] rather than a wider [`Housing`], because a
/// machine without a name for the reader keeps paying: reaching this with
/// [`Reader::Whole`] answers [`housed`] arm for arm, so adopting it costs
/// nothing, and a machine adopts it one leaving at a time.
///
/// Written as one walk over the closed product of the two, so an arm added to
/// either [`Settled`] or [`Reader`] is named here by the compiler rather than
/// falling to a wildcard that would have granted or forgiven a debt.
#[inline]
#[must_use]
pub const fn owed(owed: Owed) -> Settled {
    let Owed {
        cell,
        housing,
        reader,
    } = owed;
    match (housed(housing), reader) {
        (Settled::Stands, _) => Settled::Stands,
        (Settled::Ended, _) => Settled::Ended,
        (Settled::EndedUnread, _) => Settled::EndedUnread,
        (Settled::EndedOwing, Reader::Whole) => Settled::EndedOwing,
        (Settled::EndedOwing, Reader::Nothing) => Settled::EndedUnread,
        (Settled::EndedOwing, Reader::Upto(last)) => {
            match cell.number() <= last.number() {
                true => Settled::EndedOwing,
                false => Settled::EndedUnread,
            }
        }
    }
}

/// Which kind of step opened one forwarding permission.
///
/// **The field that keeps two permissions over one cell apart.** A machine
/// that records a carrier at every load as well as at every store, in one
/// slot, measures a loss: `free` gains a hundred and fourteen file reads,
/// `malloc` four hundred and four, and the object grows five hundred and
/// forty-eight thousand eight hundred and sixty-four bytes. The cause is the
/// slot rather than the idea: a single `Option` holding both permissions lets
/// every load overwrite the store's window that is still standing and still
/// worth more.
///
/// [`Standing::UntilCellWritten`] parted the two *lifetimes*. This parts the
/// two *permissions*, so the requirement that they occupy different slots is
/// stated by the type instead of being remembered by whoever writes the
/// machine next.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Opened {
    /// A load of the cell opened it. The cell is authoritative.
    ByLoad,

    /// A store into the cell opened it. The register the value was written
    /// out of is the carrier.
    ByStore,
}

/// Whether two permissions over one cell share one slot.
///
/// A closed pair rather than a `bool`, so a machine reads which of the two it
/// was told, and a third answer added later reaches every caller by name.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sharing {
    /// One slot holds both. The later replaces the earlier and nothing worth
    /// keeping is lost.
    One,

    /// Two slots, or one of the two is lost.
    Two,
}

/// Answers whether two permissions over one cell share one slot.
///
/// **The rule, said once.** Two permissions opened the same way are one
/// arrangement observed twice and the later is the better of them, so one
/// slot is right. Two opened differently are two arrangements: the store's
/// carrier holds a value a load recovers only by a read, and the load's
/// window reaches cells no store of this body ever wrote. A machine holding
/// one slot for those keeps whichever arrived last, which is how the
/// measurement above comes out a loss.
///
/// Written as one walk over the closed product of the two.
#[inline]
#[must_use]
pub const fn shares(lhs: Opened, rhs: Opened) -> Sharing {
    match (lhs, rhs) {
        (Opened::ByLoad, Opened::ByLoad) => Sharing::One,
        (Opened::ByStore, Opened::ByStore) => Sharing::One,
        (Opened::ByLoad, Opened::ByStore) => Sharing::Two,
        (Opened::ByStore, Opened::ByLoad) => Sharing::Two,
    }
}

/// Both halves travel together because the answer needs both, and a machine
/// holding them apart answers the lifetime and calls it a permission: the
/// permission says what is taken and [`Asked`] says what this step is.
///
/// The permission is an [`Option`] rather than a [`Forwarding`] with a
/// reserved arm, because *no permission stands here* is the ordinary case at
/// most steps of every body, and it is an absence rather than a permission of
/// some third lifetime.
#[derive(Copy, Clone, Debug)]
pub struct Taking<'a> {
    /// What this step is, in the four the permission is weighed against.
    pub asked: Asked,

    /// The permission standing at this step, absent where none does.
    pub permission: Option<&'a Forwarding>,
}

/// Answers what one step gains by taking the permission standing at it.
///
/// **The handle a machine calls where it would otherwise carry a `bool`.**
///
/// A machine that holds `permitted: bool` has collapsed two questions into
/// one name. Over the closed product [`Forwarding::stands`] walks, taking is
/// a gain in **three** asks and the lifetime alone stands in **four**: the
/// arm they part on is a permission carried past a step that reads nothing of
/// it, where the window is still open and taking it only holds the carrier
/// for somebody else's read. A `bool` answers *permitted* there and the
/// machine takes it.
///
/// The absence answers [`Worth::Declined`] rather than the caller matching it
/// first, because a caller that matched would write the stop itself and
/// two spellings of one stop part exactly the way two `bool`s do. There is
/// no `bool` anywhere in this signature, which is the whole of what it is
/// for.
#[inline]
#[must_use]
pub const fn taken(taking: Taking<'_>) -> Worth {
    let Taking { asked, permission } = taking;
    let Some(permission) = permission else {
        return Worth::Declined;
    };
    permission.stands(asked)
}

/// One step, and the room the instructions it becomes are selected into.
///
/// Two slots that named fields keep apart by name whatever either end
/// becomes: the names state which is read and which is written.
pub struct Selecting<'a, 'code, E> {
    /// The room the selection is written into.
    pub into: &'a mut [E],
    /// The step being selected.
    pub opcode: &'a OpCode<'code>,
}

/// One selection, and the bytes it is written out as.
///
/// Both halves are slices, so a positional list let a caller hand them over in
/// the other order and write the selection where the bytes belonged.
pub struct Finishing<'a, E> {
    /// The selection to write out.
    pub emits: &'a [E],
    /// The bytes it is written into.
    pub into: &'a mut [u8],
}

/// One record of one program, and the room its selection is written into.
pub struct Regioning<'a, P: ?Sized, E> {
    /// The room the selection is written into.
    pub into: &'a mut [E],
    /// The program the record belongs to.
    pub program: &'a P,
    /// Which record of it is selected.
    pub record: u32,
}

/// One record of one program, asked how much room its selection needs.
pub struct Bounding<'a, P: ?Sized> {
    /// The program the record belongs to.
    pub program: &'a P,
    /// Which record of it is asked about.
    pub record: u32,
}

/// One record directed at one member of a set of unlike machines.
///
/// The frame this replaces carried `index: u16` and `record: u32` in one
/// positional list. Both are open types, so every value of either was a value
/// of the other's width and a call that swapped them type-checked: a record
/// was directed at the machine numbered by the record, into the record
/// numbered by the machine. Named fields are what make that swap a compile
/// error rather than a wrong image.
pub struct Directed<'a, P: ?Sized> {
    /// The bytes the record is written into.
    pub into: &'a mut [u8],
    /// Which machine of the set the record is directed at.
    pub index: u16,
    /// The program the record belongs to.
    pub program: &'a P,
    /// Which record of it is written.
    pub record: u32,
}

/// Forwards every operator row of a wrapping machine to the machine it
/// wraps; expanded over `polyasm_format::operator_table`.
macro operator_forwarders($($method:ident => $row:ident;)+) {$(
    #[inline]
    fn $method(
        &mut self,
        operands: &::polyasm_format::operands::carried::$row<'_>,
    ) -> Result<()> {
        (**self).$method(operands)
    }
)+}

/// Writes the forwarding of every operator row to the inner machine of a
/// [`Composition`], one method per row of `polyasm_format::operator_table`;
/// [`composed_emitter`] expands it in the crate that composes the machine.
pub macro operator_composed($($method:ident => $row:ident;)+) {$(
    #[inline]
    fn $method(
        &mut self,
        operands: &::polyasm_format::operands::carried::$row<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).$method(operands)
    }
)+}

/// Writes the `Emitter` default of every operator row: the row's fallback.
///
/// The row's record is the portable body of the instruction's intrinsic
/// (`core::polyasm::intrinsics`), which the compiler emits with every row it
/// writes, and the default enters it with the descriptor address exactly as
/// `Call1` enters a record. Every machine answers the row with zero lines of
/// its own; a machine with engines for the operator (the NPU tensor, vector
/// and DMA engines, BLAS-style CPU kernels, the interpreter's native answer)
/// overrides the method and answers the descriptor itself. Expanded over
/// `polyasm_format::operator_table`, one method per row, one-to-one with the
/// operator table of `core::polyasm::intrinsics`.
macro operator_fallbacks($($method:ident => $row:ident;)+) {$(
    #[doc = concat!("Answers `", stringify!($row), "` with its fallback; see `operator_fallbacks!`.")]
    #[inline]
    fn $method(
        &mut self,
        operands: &::polyasm_format::operands::carried::$row<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::$row { argument0, record } = *operands;
        self.emit_Call1(&::polyasm_format::operands::carried::Call1 { argument0, record })
    }
)+}

/// Every instruction of PolyASM, one method each, and the directives around
/// them.
///
/// What a machine writes, which is everything it answers without a program.
/// A machine is where hardware dependency lives, and almost none of it needs
/// to know which program is compiled: how wide its file is, what one step is
/// selected as, what a selection becomes in bytes, and every directive a
/// backend walks are all answers about the *target*. Only [`Machine::region`]
/// and [`Machine::upper_bound`] read a program, and those two live on
/// [`Machine`].
///
/// The split is what makes method syntax work. `P` is a parameter of
/// [`Machine`], so a method that leaves it unmentioned gives inference
/// nothing to solve from, and a machine implementing `Machine<P>` for every
/// `P` (which every machine here does) would leave `machine.open(0)`
/// ambiguous, with the caller unable to say which `P` it means. Naming the
/// two that read a program apart from the rest is the type stating what holds
/// of the rest.
///
/// [`Self::REGISTERS`] is an associated constant, because the width is a fact
/// the machine answers and a caller leaves alone. That costs object-safety,
/// which costs nothing here: `dyn` is a means of storage in this crate and
/// stays off every passing path, and a set of unlike machines is a tuple
/// whose members are each monomorphised.
///
/// **One registry row is one method, and every method names its row.** A tag
/// turns a family into a single question a machine claims or declines whole,
/// so a target spelling three rows of four would answer for all four or
/// none; a method per row lets each machine answer each row, and lets the
/// compiler name the machine that answers none. `Fadd32` and `Xadd32` are two
/// methods, and which register file each writes is the row's own answer,
/// carried in the method it wrote.
///
/// The methods named after registry rows are written explicitly beside the
/// exhaustive dispatcher, so every method and every dispatch arm reads
/// without expanding generated code. The operator rows (`Gemm` through
/// `Compact`) share one body, the fallback `operator_fallbacks!` writes over
/// `polyasm_format::operator_table`, the one list of those rows and of their
/// intrinsics in `core::polyasm::intrinsics`. The rest are the directives a
/// backend gives that every row leaves unspelled: opening a record, marking a
/// landing, and the permissions a walk hands down.
///
/// Method names are the registry's own spelling, prefixed with `emit_`,
/// so `emit_Xadd32` is the row `Xadd32`, and reading it that way round is the
/// one way to read it.
///
/// No method allocates. A machine is often hardware and hardware has no heap,
/// so every answer is written into a caller's slice and its length returned.
#[allow(non_snake_case, unused_attributes)]
pub trait Emitter: Environment {
    /// How many registers this machine's file has.
    ///
    /// An associated constant rather than a parameter of the trait, because
    /// the width is the machine's own property: a caller that passed a number
    /// would pass an unchecked one. It is the single statement of the length
    /// [`Environment::registers`] answers, and it comes from the spec,
    /// `polyasm_format`'s register set width, or the count the silicon
    /// actually has, eleven for eBPF.
    const REGISTERS: usize;

    /// One instruction of this machine's own instruction set.
    ///
    /// The machine answers what it emits into, so every target's encoding has
    /// one spelling, the machine's own. `Copy` because a selection writes into
    /// a caller's slice and reads back out of it, and `Default` because that
    /// slice exists before anything is selected into it: the caller lends
    /// [`Self::upper_bound`] of them, and only a type with an empty value is
    /// lendable.
    type Emit: Copy + Default;

    /// Selects the instructions one step becomes, and answers how many.
    ///
    /// `&self`, because selection is a function of the step and the target
    /// alone, apart from anything the machine accumulated. What a branch
    /// reaches is open here (an emit carries the step index it names and
    /// [`Self::finish`] resolves it once every emit's length is known), which
    /// is what keeps this a pure selection.
    ///
    /// No default stands here. A default stop compiles for a machine
    /// nobody wrote a selection for and reads, at the site, exactly like a
    /// machine that was asked and declined; required, the machine that has
    /// written none is named where it is declared.
    fn select(&self, selecting: Selecting<'_, '_, Self::Emit>)
    -> Result<usize>;

    /// Writes the bytes a selection becomes, and answers how many.
    ///
    /// This is the byte emission, and it is where the machine takes over the
    /// emit role once spread across every frontend: a frontend stops at moving
    /// source semantics into PolyASM's vocabulary and assigning its own SSA to
    /// PolyASM registers, and everything after that is here. It is also where
    /// a transfer's target becomes an offset, because only a walk over the
    /// whole selection knows what each emit costs.
    ///
    /// No default stands here, for the reason [`Self::select`] has none.
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize>;

    /// Opens one record for emission.
    ///
    /// A backend walks PolyASM and directs the lowering; each directive below
    /// is one call, and what it becomes on the metal is this machine's to
    /// decide. The backend chooses *which* records are opened and *when* (all
    /// of them before entry, one on entry, or none at all where it steps them
    /// instead), and the machine alone chooses how they are spelled.
    fn open(&mut self, record: u32) -> Result<()>;

    /// Closes the record being emitted and answers its length in bytes.
    fn close(&mut self) -> Result<usize>;

    /// Marks the step something transfers to.
    ///
    /// Directed immediately before any step named by a jump or a branch. It
    /// tells a machine holding guest registers in host registers where to
    /// write them back, so the machine spills at landings alone and stays
    /// right.
    fn emit_label(&mut self, labeled: Labeled) -> Result<()>;

    /// Names the guest registers a later step still reads.
    ///
    /// A machine that holds guest registers in host ones writes them back
    /// wherever control leaves, and a register nothing reads again is written
    /// back for no reader. This carries the set that a reader exists for, as
    /// a bit set over the integer file with bit `n` naming guest register `n`,
    /// so the write-back drops the rest.
    ///
    /// The default accepts it and does nothing, because the set is a
    /// permission to write less rather than an instruction to write
    /// differently: a machine that writes every held register back is correct
    /// whatever this says, so a machine with no register cache owes this
    /// nothing.
    ///
    /// A walk that answers nothing leaves the set at every bit, which is what
    /// a machine reads before the first call.
    #[inline]
    fn live(&mut self, _registers: u32) {}

    /// Names the guest registers the step directed next still has a reader
    /// for, its own operands included.
    ///
    /// Directed immediately before every step, beside [`Self::live`], and the
    /// whole difference between the two is *where* they are read.
    /// [`Self::live`] answers what a transfer at the end of the step owes the
    /// edge it leaves on, so it names what a reader exists for *after* the
    /// step; this answers what a write-back in the *middle* of one owes, so
    /// it names what a reader exists for at the step itself.
    ///
    /// A machine holding guest registers in host ones runs out of them mid
    /// step and writes one back to take its place, and that is the write-back
    /// this set narrows. The leaving set is the wrong narrowing for it: a
    /// step's own operands are read after the write-back and stay outside
    /// that set, so an eviction that consulted it would drop a value the step
    /// is about to read and reload it out of a file the drop left behind.
    ///
    /// The default accepts it and does nothing, for the reason
    /// [`Self::live`]'s does: writing every evicted register back is correct
    /// whatever this says, so this is a permission to write less rather than
    /// an instruction to write differently. A walk that answers nothing leaves
    /// the set at every bit, which is what a machine reads before the first
    /// call.
    #[inline]
    fn reaching(&mut self, _registers: u32) {}

    /// Names the one cell of the guest register file the step directed next
    /// reads out of the step directed last, rather than out of the file.
    ///
    /// A step writes its answer to the file and the step beside it reads the
    /// same cell straight back, and the two are adjacent in the emission with
    /// nothing at all between them. The host register the write came out of
    /// still holds the value at the read, so the read is a load of a cell
    /// whose contents are already in a register, and the store buffer is what
    /// answers it.
    ///
    /// It carries a [`Forwarded`] rather than a bare register, and the reason
    /// is stated there: a register number alone names one cell per bank, and
    /// a machine holding the cell it wrote last compares this against it. A
    /// comparison that reads only the number answers *equal* across two banks
    /// and hands back a host register holding the other file's value.
    ///
    /// # The lifetime is carried too
    ///
    /// It is a [`Forwarding`], so every permission arrives with the
    /// [`Standing`] that says how far it reaches, and a machine that matches
    /// it names both arms or the build stops. The cell alone was a lifetime
    /// of one step written nowhere but in this comment; a machine widening
    /// the window and a walk widening the window then each held their own
    /// answer to how long it lasts, and two answers to one question part
    /// without anything stopping. [`Forwarding::stands_after`] is where the
    /// rule now lives, and a machine holds none of its own.
    ///
    /// A machine that has learned to widen nothing is still correct: it
    /// treats every arrival as [`Standing::ThroughNextStep`], because
    /// forwarding less is a reload and the value stays right. What it must
    /// keep apart is a widened permission and the narrow one it understands,
    /// which a bare cell would let it confuse silently.
    ///
    /// Absence is [`None`] rather than a cell that means none. Every register
    /// of every bank is a register some step writes, so a reserved name would
    /// be a name a step carries, and the point where nothing forwards is the
    /// common point rather than the odd one.
    ///
    /// # Directed before every step, including where nothing forwards
    ///
    /// [`None`] is said as often as a cell is, the way [`Self::at_pc`] names
    /// a counter at every step rather than at the interesting ones. **That is
    /// what makes the permission safe to hold in a field.** A directive said
    /// only where something forwards would leave the last cell standing over
    /// every step after it, and a machine reading a field nobody told it to
    /// clear would answer a load out of a host register three steps of
    /// arithmetic have since overwritten. A machine therefore keeps one field,
    /// writes whatever this says into it, and reads it back at the next step
    /// with no clearing of its own.
    ///
    /// # What the walk owes before it names one
    ///
    /// The permission is the walk's to give and every one of these is the
    /// walk's to check, because none of them is visible from inside a single
    /// `emit_*`:
    ///
    /// - The step directed last wrote that register, and a step directed after
    ///   it reads it.
    /// - Every step the [`Standing`] spans lies on one edge. A landing among
    ///   them is a point another edge arrives at carrying its own file, so
    ///   [`Self::joined`] and this stand at different points.
    /// - Nothing among them writes the cell from outside this emission: a call,
    ///   a computed call, a host operation, a return and a trap all hand the
    ///   file to somebody else, and a step that is one of those ends the run.
    ///
    /// [`Standing::ThroughNextStep`] asks those of one pair of steps.
    /// [`Standing::UntilCarrierWritten`] asks them of every step it spans,
    /// which is the whole of what widening the window costs the walk. The end
    /// of the window stays off the walk's bill under the wide arm: that end is
    /// a write the machine itself emits, and [`Forwarding::stands_after`] is
    /// what the machine asks about it.
    ///
    /// A walk short of an answer to all four names nothing, which costs the
    /// reload and stays right.
    ///
    /// # Where the state goes
    ///
    /// Outside every `emit_*` body. The body that reads an operand asks for
    /// the operand and writes one instruction; a body that asked *whether*
    /// the operand forwards would carry the walk's own answer as a branch of
    /// its own, which is the shape this trait stops everywhere else. The state
    /// belongs beside [`Self::promote`]'s: a field this directive writes, read
    /// by whatever the machine already calls to turn a guest register into an
    /// operand, so every body stays exactly the instruction it was.
    ///
    /// # What it leaves alone
    ///
    /// It keeps the *write*. The cell is written whatever this says, and
    /// which writes a later reader exists for is [`Self::live`]'s answer
    /// alone. This closes the load alone.
    ///
    /// The default accepts it and does nothing, for the reason
    /// [`Self::live`]'s does: a machine that reads every operand out of the
    /// file is correct whatever this says, so this is a permission to read
    /// less rather than an instruction to read differently. A walk that
    /// answers nothing leaves every machine exactly where it stands.
    #[inline]
    fn forwarded(&mut self, _forwarding: Option<Forwarding>) {}

    /// Names the guest registers a machine holds in host ones for the whole
    /// of this record.
    ///
    /// Directed once, immediately after [`Self::promote`] and before any step
    /// or landing of the record is directed, because what it says holds of the
    /// whole record rather than of the point it is said at. That is the whole
    /// of its soundness: a placement that stays fixed is one every edge into
    /// every landing agrees about with nothing computing the agreement, so a
    /// landing owes the file nothing.
    ///
    /// What the machine still owes is the file itself, wherever somebody else
    /// reads it: a call, a computed call, a host operation, a return and a
    /// trap. A machine that takes this has to write a held register back at
    /// each of those and read it again after the ones it comes back from.
    ///
    /// It answers `Result` where [`Self::live`] and [`Self::promote`] answer
    /// unit, because taking a register is emission: the value is read out of
    /// the file where the record begins, and a machine with nowhere to put it
    /// says so.
    ///
    /// The default takes nothing and emits nothing. A machine that holds a
    /// guest register only within a step run is correct whatever this says,
    /// so this is a permission rather than an instruction, and a walk that
    /// answers an empty list gives the permission to nothing.
    ///
    /// The list arrives worth first and each entry says whether the record
    /// writes the register at all, which is [`Seat`]'s reason for standing.
    /// A machine with room for fewer seats than are offered takes them from
    /// the front.
    #[inline]
    fn resident(&mut self, _named: Residence<'_>) -> Result<()> {
        Ok(())
    }

    /// States whether the opened record contains invocation-private spills.
    /// Called before residence; absence of this directive requires a machine
    /// to reserve its private-storage base conservatively.
    #[inline]
    fn private_storage(&mut self, _required: bool) {}

    /// Offers floating-bank registers for a fixed assignment across a record.
    ///
    /// This has the same lifetime as `resident`, but names the floating bank.
    /// A machine taking a seat preserves all 64 cell bits, synchronizes it
    /// before external readers, and reloads it after every call that writes
    /// it. The default leaves every floating cell in the register file.
    #[inline]
    fn floating_resident(&mut self, _named: Residence<'_>) -> Result<()> {
        Ok(())
    }

    /// Optionally emits an indexed load/bitcast pair as one memory read.
    /// False leaves emission and register state untouched; the caller then
    /// emits the two original rows. True replaces both rows and preserves
    /// every floating cell except the named destination, including all 64
    /// destination bits (a 32-bit read clears the upper half).
    #[inline]
    fn floating_indexed_load(
        &mut self,
        _load: FloatingIndexedLoad,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Names the one cell of this record's own frame a host register stands
    /// for, for as long as the record lasts.
    ///
    /// Directed once, immediately after [`Self::open`] and before any step of
    /// the record is directed, because what it says holds of the whole body
    /// rather than of the point it is said at.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that reads and writes the cell wherever the record
    /// names it is correct whatever this says, so this is a permission rather
    /// than an instruction. A walk that answers [`None`] gives that
    /// permission to nothing, which is what a machine reads before the first
    /// call.
    #[inline]
    fn promote(&mut self, _cell: Option<Promoted>) {}

    /// Names the step directed next as one that reaches the promoted cell.
    ///
    /// Directed before every step of the record, the way [`Self::live`] is,
    /// because the question is a point rather than a base register. A guest
    /// re-forms the address of its own local wherever it reads one, and the
    /// register it lands in is whichever one is free, so the same register
    /// addresses the cell at one step of a record and something else at
    /// another. The walk answers which *points* reach the cell, and this
    /// carries that answer one point at a time.
    ///
    /// This and [`Self::off_cell`] are two directives rather than one
    /// carrying a flag. A machine handed `reaches: bool` splits its own body
    /// on it, which is the walk's branch taken apart inside the machine
    /// rather than answered by which directive arrived; the walk already
    /// knows which of the two it is naming, and saying so is the whole of
    /// what it has to say.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that reads and writes the cell in the guest's memory
    /// wherever the record names it is correct whatever this says.
    #[inline]
    fn at_cell(&mut self) {}

    /// Names the step directed next as one that stays off the promoted cell.
    ///
    /// The other of the pair [`Self::at_cell`] opens, directed at the same
    /// points and for the same reason.
    #[inline]
    fn off_cell(&mut self) {}

    /// Names how many guest registers are live at once at the busiest point
    /// of the record about to be opened.
    ///
    /// Directed before [`Self::open`], because what a machine does with it is
    /// decide how wide a record's own bank is, and a bank is stood up when
    /// the record opens. A machine whose bank costs the record nothing leaves
    /// it unread; a machine whose widest slots are bought with a save at the
    /// opening and a restore at every exit reads it to buy none for a record
    /// that leaves them empty.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that gives every record its whole bank is correct
    /// whatever this says.
    #[inline]
    fn pressure(&mut self, _registers: u32) {}

    /// Names the landing directed next as one more than one edge reaches.
    ///
    /// Directed before [`Self::emit_label`] and read by it, because a landing
    /// is the only point the answer says anything about. A landing more than
    /// one edge reaches is a point where the machine knows no single
    /// arrangement of its own registers, so whatever it holds has to be
    /// written where every edge agrees to look, which is the register file.
    ///
    /// [`Self::entered_once`] is the other landing and the two are two
    /// directives, for the reason [`Self::at_cell`] and [`Self::off_cell`]
    /// are: a machine handed `elsewhere: bool` writes the walk's own branch a
    /// second time inside itself.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that writes the file at every landing is correct
    /// whatever this says, and a walk that answers nothing leaves every
    /// machine exactly where it stands.
    #[inline]
    fn joined(&mut self) {}

    /// Names the landing directed next as one a single edge reaches.
    ///
    /// The other of the pair [`Self::joined`] opens. Such a landing has every
    /// edge in agreement, so a machine carries whatever arrangement it already
    /// held across it.
    #[inline]
    fn entered_once(&mut self) {}

    /// Names the guest registers every edge into the landing directed next
    /// agrees are counted narrow.
    ///
    /// Directed before [`Self::emit_label`] and read by it, beside
    /// [`Self::joined`], because a landing is the one point where a machine
    /// loses what it counted. A machine that keeps a set of registers whose
    /// upper half it finds zero empties that set wherever control arrives
    /// from elsewhere, since an edge it skipped carries its own values. This
    /// names the part of the set every edge agrees about, so the emptying
    /// takes what the edges disagree on and leaves the rest.
    ///
    /// Being *agreed* is the whole of the soundness, and it is a property of
    /// the value rather than of where the value sits. A register whose upper
    /// half is zero is written back to the file with a zero upper half and
    /// read out of it the same way, so a set the edges agree on survives the
    /// write-back the landing makes and the placement each edge happened to
    /// leave.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that counts nothing across a landing is correct
    /// whatever this says, and a walk that answers nothing leaves every
    /// machine exactly where it stands.
    #[inline]
    fn counted(&mut self, _registers: u32) {}

    /// Names the step directed next as one sitting on a chain some loop
    /// carries around its own back edge.
    ///
    /// Directed before every step of the record, the way [`Self::at_cell`] is,
    /// because what it separates is one step from the one beside it rather
    /// than one record from another. A machine reads it where it holds two
    /// spellings of the same step whose costs differ in latency rather than in
    /// count: the shorter-latency one belongs wherever a turn of a loop waits
    /// on the answer.
    ///
    /// [`Self::off_chain`] is the step nothing waits on, and the two are two
    /// directives for the reason [`Self::at_cell`] and [`Self::off_cell`] are.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine with one spelling per step is correct whatever this
    /// says. A walk that directs neither leaves every step spelled the way a
    /// machine spelled it before.
    #[inline]
    fn on_chain(&mut self) {}

    /// Names the step directed next as one no loop waits on.
    ///
    /// The other of the pair [`Self::on_chain`] opens: nothing waits on this
    /// step's answer, so the fewer-instruction spelling is the one that
    /// belongs here.
    #[inline]
    fn off_chain(&mut self) {}

    /// Names the step directed next as one whose address is formed out of a
    /// register the record loaded from memory.
    ///
    /// Directed before every step of the record, the way [`Self::at_cell`] is.
    /// What it separates is the one case in which folding an access's address
    /// arithmetic into a single instruction costs more than it saves.
    ///
    /// A machine folding a linear-memory access's addition into one
    /// instruction's index removes an addition and adds nothing — as long as
    /// the register it indexes by is already standing. Where the last thing
    /// that wrote that register was itself a load, the fold puts that load in
    /// the dependency chain of this access's address, and the two are then
    /// serialised where the unfolded spelling had the addition to hide the
    /// latency in. A fold measured as a win over rows whose base stands and
    /// as a loss over rows whose base was just read is the same fold; the
    /// difference is entirely this.
    ///
    /// Which rows those are is a question beyond one step at a time. It is a
    /// reading of the row that *last wrote* the base, and only a walk that
    /// has already passed that row holds it, which is why it is directed
    /// rather than derived.
    ///
    /// [`Self::off_loaded_base`] is the step whose base no load wrote, and
    /// the two are two directives for the reason [`Self::at_cell`] and
    /// [`Self::off_cell`] are.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that folds nothing, or folds everything, is correct
    /// whatever this says.
    #[inline]
    fn on_loaded_base(&mut self) {}

    /// Names the step directed next as one whose address is formed out of a
    /// register no load of this record wrote.
    ///
    /// The other of the pair [`Self::on_loaded_base`] opens, and it covers
    /// three cases a machine treats alike: a step that addresses nothing, a
    /// step whose base no row of this record writes at all — the frame
    /// pointer is the whole of that case — and a step whose base was last
    /// written by something other than a load. In every one of them the value
    /// the address is formed from is standing where the access is reached,
    /// so a fold pays.
    #[inline]
    fn off_loaded_base(&mut self) {}

    /// Names the guest program counter of the step directed next.
    ///
    /// Directed before every step of the record, the way [`Self::at_cell`] is,
    /// and before the landing that step carries, because the landing is part
    /// of the same step and a machine that stops one of the two stops at
    /// the same place.
    ///
    /// What it is for is the stop. A machine stops out of the middle of
    /// an `emit`, and the value it hands back names a category and nothing
    /// else: the words are stated on a stream and the site is lost by the time
    /// a caller reads the failure. A caller told which step this directs last
    /// holds the site the stop belongs to without the machine
    /// having to carry one, because the step directed last is the step
    /// stopped.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that keeps no site is correct whatever this says,
    /// and its caller reports a stop that names no step, which is what
    /// every caller had before.
    #[inline]
    fn at_pc(&mut self, _pc: u32) {}

    /// Directs a call of a record that is placed on another machine.
    ///
    /// One image is spread over the devices that are present, so a body this
    /// machine holds calls bodies other machines hold. Performing that call
    /// belongs to whatever owns both machines (this one enters neither a
    /// kernel program nor a synthesised design), so what it emits is a
    /// handshake with that owner, carrying the record and where the placement
    /// put it.
    ///
    /// The placement crosses as a [`Placed`] rather than as a machine index,
    /// because "nowhere, stepped by the runtime" is one of its answers and a
    /// reserved index only stands in for it: a machine that forgot to compare
    /// would emit a handshake naming an absent machine. A machine whose seam
    /// is a number spells the interpreted case itself, at the point where it
    /// writes bytes.
    ///
    /// The registers stay unmarshalled: PolyASM passes its arguments and its
    /// answer in the register file, and the file is shared state the runtime
    /// reads on both sides. Only the two numbers cross.
    ///
    /// Every machine answers this itself, for the reason every row's method
    /// is required: a machine placed beside no other still says so itself,
    /// and a default would say it on behalf of a machine nobody asked.
    ///
    /// The two numbers cross as one [`Called`] rather than as two arguments,
    /// for the reason [`Trapped`] is one argument.
    fn emit_call_foreign(&mut self, called: Called) -> Result<()>;

    /// Directs the stop one guard decided on.
    ///
    /// A [`crate::plugin::Guard`] decides whether a site needs one; this is
    /// what the site becomes when it does. Apart from the `Trap` row's own
    /// method, because a guard's stop is a site the backend decided to close,
    /// while the `Trap` row is an instruction the program spelled.
    ///
    /// **What this emits stops the guest in place, and the caller of the
    /// record it sits in stays unreturned to.** A stop stops the guest; a
    /// record hands back answers alone. The distinction is the whole of this
    /// method: a machine that writes the reason into the place a record's
    /// answer is read from, and then leaves the record the way a record that
    /// answered leaves it, has emitted a *value* in place of a stop, and the
    /// caller reads it as the answer it asked for. [`Reason`] names why the
    /// guest stopped, and every caller inside the guest stays outside its
    /// readers.
    ///
    /// The regex lane shows the cost. `polytime-frontend-llvm` stubs a record
    /// it fails to spell with the `Trap` row, and `aho_corasick`'s four
    /// `SlimPolyasm::<1..4>::new` are four of those stubs. A machine that
    /// writes each stub as the two instructions that load a reason and leave
    /// hands the call site an unread reason (it steps straight past the
    /// call), so the `Option<Searcher>` those records answer stays unwritten,
    /// the `Arc` inside it reads as a null guest pointer, and the atomic that
    /// clones it faults on guest address zero, eight frames away from the
    /// record that stopped. A stub that stops where it stands names itself; a
    /// stub that returns is a wrong answer wearing the shape of a right one.
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()>;

    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()>;

    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()>;

    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()>;

    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()>;

    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()>;

    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()>;

    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()>;

    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()>;

    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()>;

    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()>;

    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()>;

    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()>;

    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()>;

    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()>;

    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()>;

    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()>;

    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()>;

    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()>;

    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()>;

    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()>;

    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()>;

    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()>;

    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()>;

    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()>;

    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()>;

    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()>;

    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()>;

    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()>;

    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()>;

    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()>;

    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()>;

    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()>;

    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()>;

    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()>;

    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()>;

    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()>;

    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()>;

    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()>;

    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()>;

    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()>;

    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()>;

    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()>;

    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()>;

    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()>;

    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()>;

    /// Writes the low bits of a guest register and zeroes what is above them.
    ///
    /// `by` is how many of the low bits survive, read at the row's own width
    /// the way every other `U6` amount is. Zero is a count rather than an
    /// absence: zero bits survive, and the answer is zero.
    ///
    /// **The row exists because the two shifts that spell it stay unfolded
    /// after the fact.** A guest register is a slot of the register file, so a
    /// machine writes each step's answer back to memory and the next step
    /// loads it again; a left shift and a right shift by the same amount are
    /// therefore six instructions and two round trips through one slot, where
    /// the operation is one instruction on every target that has it. The
    /// folding stays out of the machine, because an `emit_*` body sees one
    /// row and holds nothing from the row before it, and a body that did hold
    /// something would be a lease. So the pair is stated as a row and the
    /// machine writes what a row means.
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()>;

    /// Writes the low bits of a guest register at the whole register's width.
    ///
    /// [`Emitter::emit_Xlowbits32U6`]'s row at sixty-four bits, and the one
    /// the priority-one lane actually spells: `shl $0x3f` and `shr $0x3f` on
    /// one slot are this row with `by` of one.
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()>;

    /// Adds a step to a guest register and takes the landing while the sum
    /// differs from a bound, at thirty-two bits.
    ///
    /// **A counted loop's whole back edge, as one row.** The two rows it
    /// replaces are an add-immediate and a compare-immediate-and-branch, and
    /// between them the sum goes to the register file and comes back: the
    /// shipped image spells the turn as a load, an add, a store, a compare
    /// against the slot just stored, and the branch. The compare's operand is
    /// the value the store wrote and the add already had in a host register,
    /// so what the turn waits on is the store forwarding to the load rather
    /// than the arithmetic.
    ///
    /// The folding stays out of the machine, for the reason
    /// [`Emitter::emit_Xlowbits32U6`] states: an `emit_*` body sees one row
    /// and holding the row before it is a lease. So the pair is a row.
    ///
    /// # It transfers and it writes, in that order
    ///
    /// Every other row of this trait that carries a landing writes nothing,
    /// and a pass that settles "what does this row write" by first asking
    /// "does this row transfer" answers *nothing* here and errs twice: a
    /// forwarding reads the register's stale slot, and a definition count
    /// comes up one short. `polyasm_format::transfer::steps_and_branches` is
    /// the reading that says so, and it is asked before the transfer reading.
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()>;

    /// Adds a step to a guest register and takes the landing while the sum
    /// differs from a bound, at sixty-four bits.
    ///
    /// [`Emitter::emit_XaddBrIfXneq32I32`]'s row at the whole width, and
    /// everything stated there holds of this one.
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()>;

    /// Adds an unsigned constant into the low half of one integer cell,
    /// reading and writing that one cell.
    ///
    /// **The same-cell sibling of `Xadd32U32`.** That row names two cells, and
    /// a machine holding the guest file in memory lowers it as a load, an
    /// arithmetic step and a store: three instructions and sixteen bytes on
    /// x86-64. Where the two names are one cell, the same work is one
    /// read-modify-write of seven bytes, and that choice stays out of an
    /// emission body: one opcode is one method and a body carries no `if`.
    /// So the same-cell case is its own row, and a lowering that meets
    /// `Xadd32U32` with one name twice hands it over as this one.
    ///
    /// **What this row promises, and where it stops.** It writes the low half
    /// and leaves the high half unstated, which is exactly what separates it
    /// from `Xadd32U32`: that row's `U32` names a widening write of the whole
    /// cell. Whether the two interchange at a site is [`Forwarding`]'s
    /// question rather than this row's; see [`Seated`] and [`seated`], which
    /// is where the invariant that decides it is stated.
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()>;

    /// [`Emitter::emit_Xacc32U32`]'s row at the whole width.
    ///
    /// The high half is the cell's own here, so there is no seating question
    /// to ask of it at all: a whole-width accumulate defines every bit it
    /// reads.
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()>;

    /// Bitwise *and* of one integer cell with an unsigned constant, in place.
    ///
    /// [`Emitter::emit_Xacc32U32`]'s shape at a different operation, and the
    /// largest of the immediate family by a wide margin: three thousand and
    /// sixty-one sites of the shipped image spell it as a load, an `and` of
    /// an immediate and a store back, where the cell is masked where it
    /// stands.
    ///
    /// **What this row promises, and where it stops.** Like every accumulate,
    /// it writes the half its width names and leaves the half above unstated.
    /// Whether it stands where a widening `XBand32` stands is [`kept`]'s
    /// question alone.
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()>;

    /// [`Emitter::emit_Xand32U32`]'s row at the whole width.
    ///
    /// The high half is the cell's own here, so there is no seating question
    /// to ask of it at all: a whole-width accumulate defines every bit it
    /// reads.
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()>;

    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()>;

    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()>;

    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()>;

    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()>;

    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()>;

    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()>;

    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()>;

    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()>;

    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()>;

    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()>;

    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()>;

    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()>;

    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()>;

    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()>;

    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()>;

    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()>;

    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()>;

    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()>;

    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()>;

    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()>;

    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()>;

    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()>;

    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()>;

    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()>;

    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()>;

    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()>;

    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()>;

    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()>;

    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()>;

    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()>;

    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()>;

    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()>;

    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()>;

    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()>;

    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()>;

    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()>;

    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()>;

    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()>;

    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()>;

    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()>;

    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()>;

    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()>;

    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()>;

    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()>;

    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()>;

    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()>;

    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()>;

    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()>;

    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()>;

    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()>;

    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()>;

    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()>;

    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()>;

    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()>;

    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()>;

    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()>;

    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()>;

    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()>;

    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()>;

    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()>;

    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()>;

    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()>;

    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()>;

    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()>;

    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()>;

    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()>;

    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()>;

    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()>;

    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()>;

    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()>;

    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()>;

    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()>;

    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()>;

    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()>;

    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()>;

    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()>;

    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()>;

    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()>;

    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()>;

    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()>;

    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()>;

    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()>;

    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()>;

    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()>;

    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()>;

    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()>;

    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()>;

    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()>;

    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()>;

    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()>;

    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()>;

    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()>;

    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()>;

    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()>;

    /// The row whose whole meaning is to stop.
    ///
    /// [`::polyasm_format::fault::fault`] answers
    /// [`::polyasm_format::fault::Fault::Always`] for it and
    /// [`::polyasm_format::fault::Fault::reason`] crosses that to
    /// [`Reason::Trap`], so the reason the guest is shown is read rather than
    /// chosen. `Reason::Unsupported` is a different reason and belongs to a
    /// site a machine fails to spell, while this row is a site the program
    /// spelled.
    ///
    /// **What this emits stops the guest in place**, for the reason
    /// [`Emitter::emit_trap`] states at length. The two methods are one
    /// sentence said at the two places a stop is decided: there by a guard,
    /// here by the program.
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()>;

    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()>;

    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()>;

    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()>;

    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()>;

    /// Reverses the source low two bytes and zeroes result bits 16..64.
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()>;

    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()>;

    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()>;

    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()>;

    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()>;

    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()>;

    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()>;

    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()>;

    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()>;

    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()>;

    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()>;

    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()>;

    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()>;

    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()>;

    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()>;

    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()>;

    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()>;

    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()>;

    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()>;

    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()>;

    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()>;

    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()>;

    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()>;

    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()>;

    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()>;

    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()>;

    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()>;

    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()>;

    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()>;

    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()>;

    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()>;

    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()>;

    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()>;

    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()>;

    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()>;

    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()>;

    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()>;

    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()>;

    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()>;

    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()>;

    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()>;

    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()>;

    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()>;

    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()>;

    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()>;

    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()>;

    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()>;

    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()>;

    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()>;

    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()>;

    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()>;

    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()>;

    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()>;

    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()>;

    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()>;

    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()>;

    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()>;

    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()>;

    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()>;

    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()>;

    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()>;

    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()>;

    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()>;

    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()>;

    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()>;

    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()>;

    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()>;

    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()>;

    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()>;

    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()>;

    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()>;

    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()>;

    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()>;

    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()>;

    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()>;

    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()>;

    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()>;

    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()>;

    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()>;

    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()>;

    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()>;

    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()>;

    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()>;

    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()>;

    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()>;

    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()>;

    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()>;

    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Ftrunc32"
        )
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Ffloor32"
        )
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Fceil32"
        )
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Fnearest32"
        )
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a square root unit for Fsqrt32"
        )
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an exponential unit for Fexp32"
        )
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fexp64"
        )
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Flog32"
        )
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Flog64"
        )
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fsin32"
        )
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fsin64"
        )
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fcos32"
        )
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fcos64"
        )
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Ftanh32"
        )
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Ftanh64"
        )
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Ferf32"
        )
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Ferf64"
        )
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fround32"
        )
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fround64"
        )
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fpow32"
        )
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Fpow64"
        )
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F32FromF16"
        )
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F32FromBf16"
        )
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F32FromF8E4m3"
        )
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F32FromF8E5m2"
        )
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F16FromF32"
        )
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for Bf16FromF32"
        )
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F8E4m3FromF32"
        )
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires an elementary unit for F8E5m2FromF32"
        )
    }

    ::polyasm_format::operator_table!(operator_fallbacks);

    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()>;

    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()>;

    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()>;

    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()>;

    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()>;

    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()>;

    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()>;

    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Ftrunc64"
        )
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Ffloor64"
        )
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Fceil64"
        )
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a float rounding unit for Fnearest64"
        )
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a square root unit for Fsqrt64"
        )
    }

    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()>;

    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()>;

    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()>;

    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()>;

    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()>;

    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()>;

    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()>;

    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()>;

    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()>;

    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()>;

    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()>;

    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()>;

    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()>;

    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()>;

    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()>;

    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()>;

    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()>;

    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()>;

    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()>;

    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()>;

    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()>;

    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()>;

    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()>;

    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()>;

    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()>;

    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()>;

    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()>;

    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()>;

    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()>;

    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()>;

    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()>;

    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()>;

    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()>;

    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()>;

    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()>;

    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()>;

    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()>;

    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()>;

    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()>;

    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()>;

    /// Shifts every lane of a vector register towards its high end by the one
    /// count an integer register holds, the `simd_shl_scalar` intrinsic.
    ///
    /// The default answers through the registry's rows in
    /// [`crate::vector::shl_scalar`]; a machine whose vector unit answers a
    /// wider shape overrides it and hands every other shape back there.
    #[inline]
    fn emit_SimdShlScalar(
        &mut self,
        operands: &crate::vector::SimdShlScalar,
    ) -> Result<()> {
        crate::vector::shl_scalar(self, operands)
    }

    /// Shifts every lane of a vector register towards its low end by the one
    /// count an integer register holds, filled as the operands name, the
    /// `simd_shr_scalar` intrinsic.
    ///
    /// The default answers through the registry's rows in
    /// [`crate::vector::shr_scalar`]; a machine whose vector unit answers a
    /// wider shape overrides it and hands every other shape back there.
    #[inline]
    fn emit_SimdShrScalar(
        &mut self,
        operands: &crate::vector::SimdShrScalar,
    ) -> Result<()> {
        crate::vector::shr_scalar(self, operands)
    }

    /// Reads one whole vector register from guest memory at any byte address,
    /// the `simd_load_unaligned` intrinsic.
    ///
    /// The default answers through the registry's rows in
    /// [`crate::vector::load_unaligned`]; a machine whose vector unit answers a
    /// wider shape overrides it and hands every other shape back there.
    #[inline]
    fn emit_SimdLoadUnaligned(
        &mut self,
        operands: &crate::vector::SimdLoadUnaligned,
    ) -> Result<()> {
        crate::vector::load_unaligned(self, operands)
    }

    /// Writes one whole vector register to guest memory at any byte address,
    /// the `simd_store_unaligned` intrinsic.
    ///
    /// The default answers through the registry's rows in
    /// [`crate::vector::store_unaligned`]; a machine whose vector unit answers
    /// a wider shape overrides it and hands every other shape back there.
    #[inline]
    fn emit_SimdStoreUnaligned(
        &mut self,
        operands: &crate::vector::SimdStoreUnaligned,
    ) -> Result<()> {
        crate::vector::store_unaligned(self, operands)
    }

    /// Gathers every byte of a vector register from a table register by the
    /// run-time indices of a third, the `simd_swizzle_dyn` intrinsic.
    ///
    /// The default answers through the registry's rows in
    /// [`crate::vector::swizzle_dyn`]; a machine whose vector unit answers a
    /// wider shape overrides it and hands every other shape back there.
    #[inline]
    fn emit_SimdSwizzleDyn(
        &mut self,
        operands: &crate::vector::SimdSwizzleDyn,
    ) -> Result<()> {
        crate::vector::swizzle_dyn(self, operands)
    }

    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()>;

    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()>;

    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()>;

    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()>;

    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()>;

    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()>;

    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()>;

    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()>;

    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()>;

    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()>;

    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()>;

    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()>;

    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()>;

    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()>;

    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a block memory unit for MemoryMove"
        )
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a block memory unit for MemorySet"
        )
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a block memory unit for MemoryCompare"
        )
    }

    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()>;

    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()>;

    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()>;

    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()>;

    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()>;

    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()>;

    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()>;

    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()>;

    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad8Abs"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad16BeAbs"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad32BeAbs"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad8Ind"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad16BeInd"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataLoad32BeInd"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad8Abs"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad16BeAbs"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad32BeAbs"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad8Ind"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad16BeInd"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketMacLoad32BeInd"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad8Abs"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad16BeAbs"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad32BeAbs"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad8Ind"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad16BeInd"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketNetworkLoad32BeInd"
        )
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataStart"
        )
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataEnd"
        )
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this target requires a packet window for PacketDataRange"
        )
    }

    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()>;

    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()>;

    /// Directs whichever row this instruction is.
    ///
    /// The one call a backend outside an implementation makes. It holds a row
    /// as a value, hands the value over, and names a row's own method nowhere,
    /// so it has no place to write a branch. The branching happens once in
    /// this default body, and the match is exhaustive.
    ///
    /// # A default, and the one every machine keeps
    ///
    /// Every method above is required on purpose: the compiler names a machine
    /// that leaves a row unanswered. This one is the opposite and for the same
    /// reason: it is the distribution rather than an answer, and a machine has
    /// nothing about it to decide. An implementation that wrote its own would
    /// be a second statement of which row reaches which method, in a place
    /// nothing holds to the first.
    ///
    /// `#[inline]` is what makes the distribution free. A
    /// backend builds `OpCode::Xadd32(..)` and hands it straight over, so the
    /// variant is known where the match is expanded, the branch folds away,
    /// and what is left is the call to that one row's method.
    #[inline]
    fn emit(&mut self, opcode: &OpCode<'_>) -> Result<()> {
        match opcode {
            OpCode::Nop(operands) => self.emit_Nop(operands),
            OpCode::Ret(operands) => self.emit_Ret(operands),
            OpCode::Call(operands) => self.emit_Call(operands),
            OpCode::Call1(operands) => self.emit_Call1(operands),
            OpCode::Call2(operands) => self.emit_Call2(operands),
            OpCode::Call3(operands) => self.emit_Call3(operands),
            OpCode::Call4(operands) => self.emit_Call4(operands),
            OpCode::CallIndirect(operands) => self.emit_CallIndirect(operands),
            OpCode::Jump(operands) => self.emit_Jump(operands),
            OpCode::BrIf(operands) => self.emit_BrIf(operands),
            OpCode::BrIfNot(operands) => self.emit_BrIfNot(operands),
            OpCode::BrIfXeq32(operands) => self.emit_BrIfXeq32(operands),
            OpCode::BrIfXneq32(operands) => self.emit_BrIfXneq32(operands),
            OpCode::BrIfXslt32(operands) => self.emit_BrIfXslt32(operands),
            OpCode::BrIfXslteq32(operands) => self.emit_BrIfXslteq32(operands),
            OpCode::BrIfXult32(operands) => self.emit_BrIfXult32(operands),
            OpCode::BrIfXulteq32(operands) => self.emit_BrIfXulteq32(operands),
            OpCode::BrIfXeq64(operands) => self.emit_BrIfXeq64(operands),
            OpCode::BrIfXneq64(operands) => self.emit_BrIfXneq64(operands),
            OpCode::BrIfXslt64(operands) => self.emit_BrIfXslt64(operands),
            OpCode::BrIfXslteq64(operands) => self.emit_BrIfXslteq64(operands),
            OpCode::BrIfXult64(operands) => self.emit_BrIfXult64(operands),
            OpCode::BrIfXulteq64(operands) => self.emit_BrIfXulteq64(operands),
            OpCode::BrIfXeq32I8(operands) => self.emit_BrIfXeq32I8(operands),
            OpCode::BrIfXeq32I32(operands) => self.emit_BrIfXeq32I32(operands),
            OpCode::BrIfXneq32I8(operands) => self.emit_BrIfXneq32I8(operands),
            OpCode::BrIfXneq32I32(operands) => {
                self.emit_BrIfXneq32I32(operands)
            }
            OpCode::BrIfXslt32I8(operands) => self.emit_BrIfXslt32I8(operands),
            OpCode::BrIfXslt32I32(operands) => {
                self.emit_BrIfXslt32I32(operands)
            }
            OpCode::BrIfXsgt32I8(operands) => self.emit_BrIfXsgt32I8(operands),
            OpCode::BrIfXsgt32I32(operands) => {
                self.emit_BrIfXsgt32I32(operands)
            }
            OpCode::BrIfXslteq32I8(operands) => {
                self.emit_BrIfXslteq32I8(operands)
            }
            OpCode::BrIfXslteq32I32(operands) => {
                self.emit_BrIfXslteq32I32(operands)
            }
            OpCode::BrIfXsgteq32I8(operands) => {
                self.emit_BrIfXsgteq32I8(operands)
            }
            OpCode::BrIfXsgteq32I32(operands) => {
                self.emit_BrIfXsgteq32I32(operands)
            }
            OpCode::BrIfXult32U8(operands) => self.emit_BrIfXult32U8(operands),
            OpCode::BrIfXult32U32(operands) => {
                self.emit_BrIfXult32U32(operands)
            }
            OpCode::BrIfXulteq32U8(operands) => {
                self.emit_BrIfXulteq32U8(operands)
            }
            OpCode::BrIfXulteq32U32(operands) => {
                self.emit_BrIfXulteq32U32(operands)
            }
            OpCode::BrIfXugt32U8(operands) => self.emit_BrIfXugt32U8(operands),
            OpCode::BrIfXugt32U32(operands) => {
                self.emit_BrIfXugt32U32(operands)
            }
            OpCode::BrIfXugteq32U8(operands) => {
                self.emit_BrIfXugteq32U8(operands)
            }
            OpCode::BrIfXugteq32U32(operands) => {
                self.emit_BrIfXugteq32U32(operands)
            }
            OpCode::BrIfXeq64I8(operands) => self.emit_BrIfXeq64I8(operands),
            OpCode::BrIfXeq64I32(operands) => self.emit_BrIfXeq64I32(operands),
            OpCode::BrIfXneq64I8(operands) => self.emit_BrIfXneq64I8(operands),
            OpCode::BrIfXneq64I32(operands) => {
                self.emit_BrIfXneq64I32(operands)
            }
            OpCode::BrIfXslt64I8(operands) => self.emit_BrIfXslt64I8(operands),
            OpCode::BrIfXslt64I32(operands) => {
                self.emit_BrIfXslt64I32(operands)
            }
            OpCode::BrIfXsgt64I8(operands) => self.emit_BrIfXsgt64I8(operands),
            OpCode::BrIfXsgt64I32(operands) => {
                self.emit_BrIfXsgt64I32(operands)
            }
            OpCode::BrIfXslteq64I8(operands) => {
                self.emit_BrIfXslteq64I8(operands)
            }
            OpCode::BrIfXslteq64I32(operands) => {
                self.emit_BrIfXslteq64I32(operands)
            }
            OpCode::BrIfXsgteq64I8(operands) => {
                self.emit_BrIfXsgteq64I8(operands)
            }
            OpCode::BrIfXsgteq64I32(operands) => {
                self.emit_BrIfXsgteq64I32(operands)
            }
            OpCode::BrIfXult64U8(operands) => self.emit_BrIfXult64U8(operands),
            OpCode::BrIfXult64U32(operands) => {
                self.emit_BrIfXult64U32(operands)
            }
            OpCode::BrIfXulteq64U8(operands) => {
                self.emit_BrIfXulteq64U8(operands)
            }
            OpCode::BrIfXulteq64U32(operands) => {
                self.emit_BrIfXulteq64U32(operands)
            }
            OpCode::BrIfXugt64U8(operands) => self.emit_BrIfXugt64U8(operands),
            OpCode::BrIfXugt64U32(operands) => {
                self.emit_BrIfXugt64U32(operands)
            }
            OpCode::BrIfXugteq64U8(operands) => {
                self.emit_BrIfXugteq64U8(operands)
            }
            OpCode::BrIfXugteq64U32(operands) => {
                self.emit_BrIfXugteq64U32(operands)
            }
            OpCode::BrTable32(operands) => self.emit_BrTable32(operands),
            OpCode::Xmov(operands) => self.emit_Xmov(operands),
            OpCode::Xzero(operands) => self.emit_Xzero(operands),
            OpCode::Xone(operands) => self.emit_Xone(operands),
            OpCode::Xconst8(operands) => self.emit_Xconst8(operands),
            OpCode::Xconst16(operands) => self.emit_Xconst16(operands),
            OpCode::Xconst32(operands) => self.emit_Xconst32(operands),
            OpCode::Xconst64(operands) => self.emit_Xconst64(operands),
            OpCode::Xadd32(operands) => self.emit_Xadd32(operands),
            OpCode::Xadd32U8(operands) => self.emit_Xadd32U8(operands),
            OpCode::Xadd32U32(operands) => self.emit_Xadd32U32(operands),
            OpCode::Xadd64(operands) => self.emit_Xadd64(operands),
            OpCode::Xadd64U8(operands) => self.emit_Xadd64U8(operands),
            OpCode::Xadd64U32(operands) => self.emit_Xadd64U32(operands),
            OpCode::Xmadd32(operands) => self.emit_Xmadd32(operands),
            OpCode::Xmadd64(operands) => self.emit_Xmadd64(operands),
            OpCode::Xsub32(operands) => self.emit_Xsub32(operands),
            OpCode::Xsub32U8(operands) => self.emit_Xsub32U8(operands),
            OpCode::Xsub32U32(operands) => self.emit_Xsub32U32(operands),
            OpCode::Xsub64(operands) => self.emit_Xsub64(operands),
            OpCode::Xsub64U8(operands) => self.emit_Xsub64U8(operands),
            OpCode::Xsub64U32(operands) => self.emit_Xsub64U32(operands),
            OpCode::XMul32(operands) => self.emit_XMul32(operands),
            OpCode::Xmul32S8(operands) => self.emit_Xmul32S8(operands),
            OpCode::Xmul32S32(operands) => self.emit_Xmul32S32(operands),
            OpCode::XMul64(operands) => self.emit_XMul64(operands),
            OpCode::Xmul64S8(operands) => self.emit_Xmul64S8(operands),
            OpCode::Xmul64S32(operands) => self.emit_Xmul64S32(operands),
            OpCode::Xctz32(operands) => self.emit_Xctz32(operands),
            OpCode::Xctz64(operands) => self.emit_Xctz64(operands),
            OpCode::Xclz32(operands) => self.emit_Xclz32(operands),
            OpCode::Xclz64(operands) => self.emit_Xclz64(operands),
            OpCode::Xpopcnt32(operands) => self.emit_Xpopcnt32(operands),
            OpCode::Xpopcnt64(operands) => self.emit_Xpopcnt64(operands),
            OpCode::Xrotl32(operands) => self.emit_Xrotl32(operands),
            OpCode::Xrotl64(operands) => self.emit_Xrotl64(operands),
            OpCode::Xrotr32(operands) => self.emit_Xrotr32(operands),
            OpCode::Xrotr64(operands) => self.emit_Xrotr64(operands),
            OpCode::Xshl32(operands) => self.emit_Xshl32(operands),
            OpCode::Xshr32S(operands) => self.emit_Xshr32S(operands),
            OpCode::Xshr32U(operands) => self.emit_Xshr32U(operands),
            OpCode::Xshl64(operands) => self.emit_Xshl64(operands),
            OpCode::Xshr64S(operands) => self.emit_Xshr64S(operands),
            OpCode::Xshr64U(operands) => self.emit_Xshr64U(operands),
            OpCode::Xshl32U6(operands) => self.emit_Xshl32U6(operands),
            OpCode::Xshr32SU6(operands) => self.emit_Xshr32SU6(operands),
            OpCode::Xshr32UU6(operands) => self.emit_Xshr32UU6(operands),
            OpCode::Xshl64U6(operands) => self.emit_Xshl64U6(operands),
            OpCode::Xshr64SU6(operands) => self.emit_Xshr64SU6(operands),
            OpCode::Xshr64UU6(operands) => self.emit_Xshr64UU6(operands),
            OpCode::Xlowbits32U6(operands) => self.emit_Xlowbits32U6(operands),
            OpCode::Xlowbits64U6(operands) => self.emit_Xlowbits64U6(operands),
            OpCode::XaddBrIfXneq32I32(operands) => {
                self.emit_XaddBrIfXneq32I32(operands)
            }
            OpCode::XaddBrIfXneq64I32(operands) => {
                self.emit_XaddBrIfXneq64I32(operands)
            }
            OpCode::Xacc32U32(operands) => self.emit_Xacc32U32(operands),
            OpCode::Xacc64U32(operands) => self.emit_Xacc64U32(operands),
            OpCode::Xand32U32(operands) => self.emit_Xand32U32(operands),
            OpCode::Xand64U32(operands) => self.emit_Xand64U32(operands),
            OpCode::Xneg32(operands) => self.emit_Xneg32(operands),
            OpCode::Xneg64(operands) => self.emit_Xneg64(operands),
            OpCode::Xeq64(operands) => self.emit_Xeq64(operands),
            OpCode::Xneq64(operands) => self.emit_Xneq64(operands),
            OpCode::Xslt64(operands) => self.emit_Xslt64(operands),
            OpCode::Xslteq64(operands) => self.emit_Xslteq64(operands),
            OpCode::Xult64(operands) => self.emit_Xult64(operands),
            OpCode::Xulteq64(operands) => self.emit_Xulteq64(operands),
            OpCode::Xeq32(operands) => self.emit_Xeq32(operands),
            OpCode::Xneq32(operands) => self.emit_Xneq32(operands),
            OpCode::Xslt32(operands) => self.emit_Xslt32(operands),
            OpCode::Xslteq32(operands) => self.emit_Xslteq32(operands),
            OpCode::Xult32(operands) => self.emit_Xult32(operands),
            OpCode::Xulteq32(operands) => self.emit_Xulteq32(operands),
            OpCode::Xsgt32(operands) => self.emit_Xsgt32(operands),
            OpCode::Xsgteq32(operands) => self.emit_Xsgteq32(operands),
            OpCode::Xugt32(operands) => self.emit_Xugt32(operands),
            OpCode::Xugteq32(operands) => self.emit_Xugteq32(operands),
            OpCode::Xsgt64(operands) => self.emit_Xsgt64(operands),
            OpCode::Xsgteq64(operands) => self.emit_Xsgteq64(operands),
            OpCode::Xugt64(operands) => self.emit_Xugt64(operands),
            OpCode::Xugteq64(operands) => self.emit_Xugteq64(operands),
            OpCode::BrIfXsgt32(operands) => self.emit_BrIfXsgt32(operands),
            OpCode::BrIfXsgteq32(operands) => self.emit_BrIfXsgteq32(operands),
            OpCode::BrIfXugt32(operands) => self.emit_BrIfXugt32(operands),
            OpCode::BrIfXugteq32(operands) => self.emit_BrIfXugteq32(operands),
            OpCode::BrIfXsgt64(operands) => self.emit_BrIfXsgt64(operands),
            OpCode::BrIfXsgteq64(operands) => self.emit_BrIfXsgteq64(operands),
            OpCode::BrIfXugt64(operands) => self.emit_BrIfXugt64(operands),
            OpCode::BrIfXugteq64(operands) => self.emit_BrIfXugteq64(operands),
            OpCode::XLoad8U32O32(operands) => self.emit_XLoad8U32O32(operands),
            OpCode::XLoad8S32O32(operands) => self.emit_XLoad8S32O32(operands),
            OpCode::XLoad16LeU32O32(operands) => {
                self.emit_XLoad16LeU32O32(operands)
            }
            OpCode::XLoad16LeS32O32(operands) => {
                self.emit_XLoad16LeS32O32(operands)
            }
            OpCode::XLoad32LeO32(operands) => self.emit_XLoad32LeO32(operands),
            OpCode::XLoad64LeO32(operands) => self.emit_XLoad64LeO32(operands),
            OpCode::XStore8O32(operands) => self.emit_XStore8O32(operands),
            OpCode::XStore16LeO32(operands) => {
                self.emit_XStore16LeO32(operands)
            }
            OpCode::XStore32LeO32(operands) => {
                self.emit_XStore32LeO32(operands)
            }
            OpCode::XStore64LeO32(operands) => {
                self.emit_XStore64LeO32(operands)
            }
            OpCode::XLoad8U32Z(operands) => self.emit_XLoad8U32Z(operands),
            OpCode::XLoad8S32Z(operands) => self.emit_XLoad8S32Z(operands),
            OpCode::XLoad16LeU32Z(operands) => {
                self.emit_XLoad16LeU32Z(operands)
            }
            OpCode::XLoad16LeS32Z(operands) => {
                self.emit_XLoad16LeS32Z(operands)
            }
            OpCode::XLoad32LeZ(operands) => self.emit_XLoad32LeZ(operands),
            OpCode::XLoad64LeZ(operands) => self.emit_XLoad64LeZ(operands),
            OpCode::XStore8Z(operands) => self.emit_XStore8Z(operands),
            OpCode::XStore16LeZ(operands) => self.emit_XStore16LeZ(operands),
            OpCode::XStore32LeZ(operands) => self.emit_XStore32LeZ(operands),
            OpCode::XStore64LeZ(operands) => self.emit_XStore64LeZ(operands),
            OpCode::XLoad8U32G32(operands) => self.emit_XLoad8U32G32(operands),
            OpCode::XLoad8S32G32(operands) => self.emit_XLoad8S32G32(operands),
            OpCode::XLoad16LeU32G32(operands) => {
                self.emit_XLoad16LeU32G32(operands)
            }
            OpCode::XLoad16LeS32G32(operands) => {
                self.emit_XLoad16LeS32G32(operands)
            }
            OpCode::XLoad32LeG32(operands) => self.emit_XLoad32LeG32(operands),
            OpCode::XLoad64LeG32(operands) => self.emit_XLoad64LeG32(operands),
            OpCode::XStore8G32(operands) => self.emit_XStore8G32(operands),
            OpCode::XStore16LeG32(operands) => {
                self.emit_XStore16LeG32(operands)
            }
            OpCode::XStore32LeG32(operands) => {
                self.emit_XStore32LeG32(operands)
            }
            OpCode::XStore64LeG32(operands) => {
                self.emit_XStore64LeG32(operands)
            }
            OpCode::XLoad8U32G32Bne(operands) => {
                self.emit_XLoad8U32G32Bne(operands)
            }
            OpCode::XLoad8S32G32Bne(operands) => {
                self.emit_XLoad8S32G32Bne(operands)
            }
            OpCode::XLoad16LeU32G32Bne(operands) => {
                self.emit_XLoad16LeU32G32Bne(operands)
            }
            OpCode::XLoad16LeS32G32Bne(operands) => {
                self.emit_XLoad16LeS32G32Bne(operands)
            }
            OpCode::XLoad32LeG32Bne(operands) => {
                self.emit_XLoad32LeG32Bne(operands)
            }
            OpCode::XLoad64LeG32Bne(operands) => {
                self.emit_XLoad64LeG32Bne(operands)
            }
            OpCode::XStore8G32Bne(operands) => {
                self.emit_XStore8G32Bne(operands)
            }
            OpCode::XStore16LeG32Bne(operands) => {
                self.emit_XStore16LeG32Bne(operands)
            }
            OpCode::XStore32LeG32Bne(operands) => {
                self.emit_XStore32LeG32Bne(operands)
            }
            OpCode::XStore64LeG32Bne(operands) => {
                self.emit_XStore64LeG32Bne(operands)
            }
            OpCode::PushFrame(operands) => self.emit_PushFrame(operands),
            OpCode::PopFrame(operands) => self.emit_PopFrame(operands),
            OpCode::PushFrameSave(operands) => {
                self.emit_PushFrameSave(operands)
            }
            OpCode::PopFrameRestore(operands) => {
                self.emit_PopFrameRestore(operands)
            }
            OpCode::StackAlloc32(operands) => self.emit_StackAlloc32(operands),
            OpCode::StackFree32(operands) => self.emit_StackFree32(operands),
            OpCode::Zext8(operands) => self.emit_Zext8(operands),
            OpCode::Zext16(operands) => self.emit_Zext16(operands),
            OpCode::Zext32(operands) => self.emit_Zext32(operands),
            OpCode::Sext8(operands) => self.emit_Sext8(operands),
            OpCode::Sext16(operands) => self.emit_Sext16(operands),
            OpCode::Sext32(operands) => self.emit_Sext32(operands),
            OpCode::XAbs32(operands) => self.emit_XAbs32(operands),
            OpCode::XAbs64(operands) => self.emit_XAbs64(operands),
            OpCode::XDiv32S(operands) => self.emit_XDiv32S(operands),
            OpCode::XDiv64S(operands) => self.emit_XDiv64S(operands),
            OpCode::XDiv32U(operands) => self.emit_XDiv32U(operands),
            OpCode::XDiv64U(operands) => self.emit_XDiv64U(operands),
            OpCode::XRem32S(operands) => self.emit_XRem32S(operands),
            OpCode::XRem64S(operands) => self.emit_XRem64S(operands),
            OpCode::XRem32U(operands) => self.emit_XRem32U(operands),
            OpCode::XRem64U(operands) => self.emit_XRem64U(operands),
            OpCode::XBand32(operands) => self.emit_XBand32(operands),
            OpCode::Xband32S8(operands) => self.emit_Xband32S8(operands),
            OpCode::Xband32S32(operands) => self.emit_Xband32S32(operands),
            OpCode::XBand64(operands) => self.emit_XBand64(operands),
            OpCode::Xband64S8(operands) => self.emit_Xband64S8(operands),
            OpCode::Xband64S32(operands) => self.emit_Xband64S32(operands),
            OpCode::XBor32(operands) => self.emit_XBor32(operands),
            OpCode::Xbor32S8(operands) => self.emit_Xbor32S8(operands),
            OpCode::Xbor32S32(operands) => self.emit_Xbor32S32(operands),
            OpCode::XBor64(operands) => self.emit_XBor64(operands),
            OpCode::Xbor64S8(operands) => self.emit_Xbor64S8(operands),
            OpCode::Xbor64S32(operands) => self.emit_Xbor64S32(operands),
            OpCode::XBxor32(operands) => self.emit_XBxor32(operands),
            OpCode::Xbxor32S8(operands) => self.emit_Xbxor32S8(operands),
            OpCode::Xbxor32S32(operands) => self.emit_Xbxor32S32(operands),
            OpCode::XBxor64(operands) => self.emit_XBxor64(operands),
            OpCode::Xbxor64S8(operands) => self.emit_Xbxor64S8(operands),
            OpCode::Xbxor64S32(operands) => self.emit_Xbxor64S32(operands),
            OpCode::XBnot32(operands) => self.emit_XBnot32(operands),
            OpCode::XBnot64(operands) => self.emit_XBnot64(operands),
            OpCode::Xmin32U(operands) => self.emit_Xmin32U(operands),
            OpCode::Xmin32S(operands) => self.emit_Xmin32S(operands),
            OpCode::Xmax32U(operands) => self.emit_Xmax32U(operands),
            OpCode::Xmax32S(operands) => self.emit_Xmax32S(operands),
            OpCode::Xmin64U(operands) => self.emit_Xmin64U(operands),
            OpCode::Xmin64S(operands) => self.emit_Xmin64S(operands),
            OpCode::Xmax64U(operands) => self.emit_Xmax64U(operands),
            OpCode::Xmax64S(operands) => self.emit_Xmax64S(operands),
            OpCode::XSelect32(operands) => self.emit_XSelect32(operands),
            OpCode::XSelect64(operands) => self.emit_XSelect64(operands),
            OpCode::Trap(operands) => self.emit_Trap(operands),
            OpCode::CallIndirectHost(operands) => {
                self.emit_CallIndirectHost(operands)
            }
            OpCode::Xpcadd(operands) => self.emit_Xpcadd(operands),
            OpCode::XmovFp(operands) => self.emit_XmovFp(operands),
            OpCode::XmovLr(operands) => self.emit_XmovLr(operands),
            OpCode::Bswap16(operands) => self.emit_Bswap16(operands),
            OpCode::Bswap32(operands) => self.emit_Bswap32(operands),
            OpCode::Bswap64(operands) => self.emit_Bswap64(operands),
            OpCode::Xadd32UoverflowTrap(operands) => {
                self.emit_Xadd32UoverflowTrap(operands)
            }
            OpCode::Xadd64UoverflowTrap(operands) => {
                self.emit_Xadd64UoverflowTrap(operands)
            }
            OpCode::XMulHi64S(operands) => self.emit_XMulHi64S(operands),
            OpCode::XMulHi64U(operands) => self.emit_XMulHi64U(operands),
            OpCode::Xbmask32(operands) => self.emit_Xbmask32(operands),
            OpCode::Xbmask64(operands) => self.emit_Xbmask64(operands),
            OpCode::XLoad16BeU32O32(operands) => {
                self.emit_XLoad16BeU32O32(operands)
            }
            OpCode::XLoad16BeS32O32(operands) => {
                self.emit_XLoad16BeS32O32(operands)
            }
            OpCode::XLoad32BeO32(operands) => self.emit_XLoad32BeO32(operands),
            OpCode::XLoad64BeO32(operands) => self.emit_XLoad64BeO32(operands),
            OpCode::XStore16BeO32(operands) => {
                self.emit_XStore16BeO32(operands)
            }
            OpCode::XStore32BeO32(operands) => {
                self.emit_XStore32BeO32(operands)
            }
            OpCode::XStore64BeO32(operands) => {
                self.emit_XStore64BeO32(operands)
            }
            OpCode::Fload32BeO32(operands) => self.emit_Fload32BeO32(operands),
            OpCode::Fload64BeO32(operands) => self.emit_Fload64BeO32(operands),
            OpCode::Fstore32BeO32(operands) => {
                self.emit_Fstore32BeO32(operands)
            }
            OpCode::Fstore64BeO32(operands) => {
                self.emit_Fstore64BeO32(operands)
            }
            OpCode::Fload32LeO32(operands) => self.emit_Fload32LeO32(operands),
            OpCode::Fload64LeO32(operands) => self.emit_Fload64LeO32(operands),
            OpCode::Fstore32LeO32(operands) => {
                self.emit_Fstore32LeO32(operands)
            }
            OpCode::Fstore64LeO32(operands) => {
                self.emit_Fstore64LeO32(operands)
            }
            OpCode::Fload32LeO64(operands) => self.emit_Fload32LeO64(operands),
            OpCode::Fload64LeO64(operands) => self.emit_Fload64LeO64(operands),
            OpCode::Fstore32LeO64(operands) => {
                self.emit_Fstore32LeO64(operands)
            }
            OpCode::Fstore64LeO64(operands) => {
                self.emit_Fstore64LeO64(operands)
            }
            OpCode::Fload32LeZ(operands) => self.emit_Fload32LeZ(operands),
            OpCode::Fload64LeZ(operands) => self.emit_Fload64LeZ(operands),
            OpCode::Fstore32LeZ(operands) => self.emit_Fstore32LeZ(operands),
            OpCode::Fstore64LeZ(operands) => self.emit_Fstore64LeZ(operands),
            OpCode::Fload32LeG32(operands) => self.emit_Fload32LeG32(operands),
            OpCode::Fload64LeG32(operands) => self.emit_Fload64LeG32(operands),
            OpCode::Fstore32LeG32(operands) => {
                self.emit_Fstore32LeG32(operands)
            }
            OpCode::Fstore64LeG32(operands) => {
                self.emit_Fstore64LeG32(operands)
            }
            OpCode::VLoad128O32(operands) => self.emit_VLoad128O32(operands),
            OpCode::Vstore128LeO32(operands) => {
                self.emit_Vstore128LeO32(operands)
            }
            OpCode::VLoad128Z(operands) => self.emit_VLoad128Z(operands),
            OpCode::Vstore128LeZ(operands) => self.emit_Vstore128LeZ(operands),
            OpCode::VLoad128G32(operands) => self.emit_VLoad128G32(operands),
            OpCode::Vstore128LeG32(operands) => {
                self.emit_Vstore128LeG32(operands)
            }
            OpCode::Fmov(operands) => self.emit_Fmov(operands),
            OpCode::Vmov(operands) => self.emit_Vmov(operands),
            OpCode::BitcastIntFromFloat32(operands) => {
                self.emit_BitcastIntFromFloat32(operands)
            }
            OpCode::BitcastIntFromFloat64(operands) => {
                self.emit_BitcastIntFromFloat64(operands)
            }
            OpCode::BitcastFloatFromInt32(operands) => {
                self.emit_BitcastFloatFromInt32(operands)
            }
            OpCode::BitcastFloatFromInt64(operands) => {
                self.emit_BitcastFloatFromInt64(operands)
            }
            OpCode::FConst32(operands) => self.emit_FConst32(operands),
            OpCode::FConst64(operands) => self.emit_FConst64(operands),
            OpCode::Feq32(operands) => self.emit_Feq32(operands),
            OpCode::Fneq32(operands) => self.emit_Fneq32(operands),
            OpCode::Flt32(operands) => self.emit_Flt32(operands),
            OpCode::Flteq32(operands) => self.emit_Flteq32(operands),
            OpCode::Feq64(operands) => self.emit_Feq64(operands),
            OpCode::Fneq64(operands) => self.emit_Fneq64(operands),
            OpCode::Flt64(operands) => self.emit_Flt64(operands),
            OpCode::Flteq64(operands) => self.emit_Flteq64(operands),
            OpCode::FSelect32(operands) => self.emit_FSelect32(operands),
            OpCode::FSelect64(operands) => self.emit_FSelect64(operands),
            OpCode::F32FromF64(operands) => self.emit_F32FromF64(operands),
            OpCode::F64FromF32(operands) => self.emit_F64FromF32(operands),
            OpCode::F32FromX32S(operands) => self.emit_F32FromX32S(operands),
            OpCode::F32FromX32U(operands) => self.emit_F32FromX32U(operands),
            OpCode::F32FromX64S(operands) => self.emit_F32FromX64S(operands),
            OpCode::F32FromX64U(operands) => self.emit_F32FromX64U(operands),
            OpCode::F64FromX32S(operands) => self.emit_F64FromX32S(operands),
            OpCode::F64FromX32U(operands) => self.emit_F64FromX32U(operands),
            OpCode::F64FromX64S(operands) => self.emit_F64FromX64S(operands),
            OpCode::F64FromX64U(operands) => self.emit_F64FromX64U(operands),
            OpCode::X32FromF32S(operands) => self.emit_X32FromF32S(operands),
            OpCode::X32FromF32U(operands) => self.emit_X32FromF32U(operands),
            OpCode::X32FromF64S(operands) => self.emit_X32FromF64S(operands),
            OpCode::X32FromF64U(operands) => self.emit_X32FromF64U(operands),
            OpCode::X64FromF32S(operands) => self.emit_X64FromF32S(operands),
            OpCode::X64FromF32U(operands) => self.emit_X64FromF32U(operands),
            OpCode::X64FromF64S(operands) => self.emit_X64FromF64S(operands),
            OpCode::X64FromF64U(operands) => self.emit_X64FromF64U(operands),
            OpCode::X32FromF32SSat(operands) => {
                self.emit_X32FromF32SSat(operands)
            }
            OpCode::X32FromF32USat(operands) => {
                self.emit_X32FromF32USat(operands)
            }
            OpCode::X32FromF64SSat(operands) => {
                self.emit_X32FromF64SSat(operands)
            }
            OpCode::X32FromF64USat(operands) => {
                self.emit_X32FromF64USat(operands)
            }
            OpCode::X64FromF32SSat(operands) => {
                self.emit_X64FromF32SSat(operands)
            }
            OpCode::X64FromF32USat(operands) => {
                self.emit_X64FromF32USat(operands)
            }
            OpCode::X64FromF64SSat(operands) => {
                self.emit_X64FromF64SSat(operands)
            }
            OpCode::X64FromF64USat(operands) => {
                self.emit_X64FromF64USat(operands)
            }
            OpCode::FCopySign32(operands) => self.emit_FCopySign32(operands),
            OpCode::FCopySign64(operands) => self.emit_FCopySign64(operands),
            OpCode::Fadd32(operands) => self.emit_Fadd32(operands),
            OpCode::Fsub32(operands) => self.emit_Fsub32(operands),
            OpCode::Fmul32(operands) => self.emit_Fmul32(operands),
            OpCode::Fdiv32(operands) => self.emit_Fdiv32(operands),
            OpCode::Fmaximum32(operands) => self.emit_Fmaximum32(operands),
            OpCode::Fminimum32(operands) => self.emit_Fminimum32(operands),
            OpCode::Ftrunc32(operands) => self.emit_Ftrunc32(operands),
            OpCode::Ffloor32(operands) => self.emit_Ffloor32(operands),
            OpCode::Fceil32(operands) => self.emit_Fceil32(operands),
            OpCode::Fnearest32(operands) => self.emit_Fnearest32(operands),
            OpCode::Fsqrt32(operands) => self.emit_Fsqrt32(operands),
            OpCode::Fexp32(operands) => self.emit_Fexp32(operands),
            OpCode::Fexp64(operands) => self.emit_Fexp64(operands),
            OpCode::Flog32(operands) => self.emit_Flog32(operands),
            OpCode::Flog64(operands) => self.emit_Flog64(operands),
            OpCode::Fsin32(operands) => self.emit_Fsin32(operands),
            OpCode::Fsin64(operands) => self.emit_Fsin64(operands),
            OpCode::Fcos32(operands) => self.emit_Fcos32(operands),
            OpCode::Fcos64(operands) => self.emit_Fcos64(operands),
            OpCode::Ftanh32(operands) => self.emit_Ftanh32(operands),
            OpCode::Ftanh64(operands) => self.emit_Ftanh64(operands),
            OpCode::Ferf32(operands) => self.emit_Ferf32(operands),
            OpCode::Ferf64(operands) => self.emit_Ferf64(operands),
            OpCode::Fround32(operands) => self.emit_Fround32(operands),
            OpCode::Fround64(operands) => self.emit_Fround64(operands),
            OpCode::Fpow32(operands) => self.emit_Fpow32(operands),
            OpCode::Fpow64(operands) => self.emit_Fpow64(operands),
            OpCode::F32FromF16(operands) => self.emit_F32FromF16(operands),
            OpCode::F32FromBf16(operands) => self.emit_F32FromBf16(operands),
            OpCode::F32FromF8E4m3(operands) => {
                self.emit_F32FromF8E4m3(operands)
            }
            OpCode::F32FromF8E5m2(operands) => {
                self.emit_F32FromF8E5m2(operands)
            }
            OpCode::F16FromF32(operands) => self.emit_F16FromF32(operands),
            OpCode::Bf16FromF32(operands) => self.emit_Bf16FromF32(operands),
            OpCode::F8E4m3FromF32(operands) => {
                self.emit_F8E4m3FromF32(operands)
            }
            OpCode::F8E5m2FromF32(operands) => {
                self.emit_F8E5m2FromF32(operands)
            }
            OpCode::Gemm(operands) => self.emit_Gemm(operands),
            OpCode::GemmGrouped(operands) => self.emit_GemmGrouped(operands),
            OpCode::Convolve(operands) => self.emit_Convolve(operands),
            OpCode::Pool(operands) => self.emit_Pool(operands),
            OpCode::MapUnary(operands) => self.emit_MapUnary(operands),
            OpCode::MapBinary(operands) => self.emit_MapBinary(operands),
            OpCode::Select(operands) => self.emit_Select(operands),
            OpCode::Gated(operands) => self.emit_Gated(operands),
            OpCode::Normalize(operands) => self.emit_Normalize(operands),
            OpCode::Softmax(operands) => self.emit_Softmax(operands),
            OpCode::Reduce(operands) => self.emit_Reduce(operands),
            OpCode::TopK(operands) => self.emit_TopK(operands),
            OpCode::Scan(operands) => self.emit_Scan(operands),
            OpCode::Rotate(operands) => self.emit_Rotate(operands),
            OpCode::Gather(operands) => self.emit_Gather(operands),
            OpCode::Scatter(operands) => self.emit_Scatter(operands),
            OpCode::Convert(operands) => self.emit_Convert(operands),
            OpCode::Fill(operands) => self.emit_Fill(operands),
            OpCode::Attend(operands) => self.emit_Attend(operands),
            OpCode::MapTernary(operands) => self.emit_MapTernary(operands),
            OpCode::Quantize(operands) => self.emit_Quantize(operands),
            OpCode::Compact(operands) => self.emit_Compact(operands),
            OpCode::Fneg32(operands) => self.emit_Fneg32(operands),
            OpCode::Fabs32(operands) => self.emit_Fabs32(operands),
            OpCode::Fadd64(operands) => self.emit_Fadd64(operands),
            OpCode::Fsub64(operands) => self.emit_Fsub64(operands),
            OpCode::Fmul64(operands) => self.emit_Fmul64(operands),
            OpCode::Fdiv64(operands) => self.emit_Fdiv64(operands),
            OpCode::Fmaximum64(operands) => self.emit_Fmaximum64(operands),
            OpCode::Fminimum64(operands) => self.emit_Fminimum64(operands),
            OpCode::Ftrunc64(operands) => self.emit_Ftrunc64(operands),
            OpCode::Ffloor64(operands) => self.emit_Ffloor64(operands),
            OpCode::Fceil64(operands) => self.emit_Fceil64(operands),
            OpCode::Fnearest64(operands) => self.emit_Fnearest64(operands),
            OpCode::Fsqrt64(operands) => self.emit_Fsqrt64(operands),
            OpCode::Fneg64(operands) => self.emit_Fneg64(operands),
            OpCode::Fabs64(operands) => self.emit_Fabs64(operands),
            OpCode::Vconst128(operands) => self.emit_Vconst128(operands),
            OpCode::VLoad8x8SZ(operands) => self.emit_VLoad8x8SZ(operands),
            OpCode::VLoad8x8UZ(operands) => self.emit_VLoad8x8UZ(operands),
            OpCode::VLoad16x4LeSZ(operands) => {
                self.emit_VLoad16x4LeSZ(operands)
            }
            OpCode::VLoad16x4LeUZ(operands) => {
                self.emit_VLoad16x4LeUZ(operands)
            }
            OpCode::VLoad32x2LeSZ(operands) => {
                self.emit_VLoad32x2LeSZ(operands)
            }
            OpCode::VLoad32x2LeUZ(operands) => {
                self.emit_VLoad32x2LeUZ(operands)
            }
            OpCode::XExtractV8x16(operands) => {
                self.emit_XExtractV8x16(operands)
            }
            OpCode::XExtractV16x8(operands) => {
                self.emit_XExtractV16x8(operands)
            }
            OpCode::XExtractV32x4(operands) => {
                self.emit_XExtractV32x4(operands)
            }
            OpCode::XExtractV64x2(operands) => {
                self.emit_XExtractV64x2(operands)
            }
            OpCode::FExtractV32x4(operands) => {
                self.emit_FExtractV32x4(operands)
            }
            OpCode::FExtractV64x2(operands) => {
                self.emit_FExtractV64x2(operands)
            }
            OpCode::VInsertX8(operands) => self.emit_VInsertX8(operands),
            OpCode::VInsertX16(operands) => self.emit_VInsertX16(operands),
            OpCode::VInsertX32(operands) => self.emit_VInsertX32(operands),
            OpCode::VInsertX64(operands) => self.emit_VInsertX64(operands),
            OpCode::VInsertF32(operands) => self.emit_VInsertF32(operands),
            OpCode::VInsertF64(operands) => self.emit_VInsertF64(operands),
            OpCode::VShuffle(operands) => self.emit_VShuffle(operands),
            OpCode::Xadd128(operands) => self.emit_Xadd128(operands),
            OpCode::Xsub128(operands) => self.emit_Xsub128(operands),
            OpCode::Xwidemul64S(operands) => self.emit_Xwidemul64S(operands),
            OpCode::Xwidemul64U(operands) => self.emit_Xwidemul64U(operands),
            OpCode::AtomicLoadI8(operands) => self.emit_AtomicLoadI8(operands),
            OpCode::AtomicLoadI16Little(operands) => {
                self.emit_AtomicLoadI16Little(operands)
            }
            OpCode::AtomicLoadI16Big(operands) => {
                self.emit_AtomicLoadI16Big(operands)
            }
            OpCode::AtomicLoadI32Little(operands) => {
                self.emit_AtomicLoadI32Little(operands)
            }
            OpCode::AtomicLoadI32Big(operands) => {
                self.emit_AtomicLoadI32Big(operands)
            }
            OpCode::AtomicLoadI64Little(operands) => {
                self.emit_AtomicLoadI64Little(operands)
            }
            OpCode::AtomicLoadI64Big(operands) => {
                self.emit_AtomicLoadI64Big(operands)
            }
            OpCode::AtomicStoreI8(operands) => {
                self.emit_AtomicStoreI8(operands)
            }
            OpCode::AtomicStoreI16Little(operands) => {
                self.emit_AtomicStoreI16Little(operands)
            }
            OpCode::AtomicStoreI16Big(operands) => {
                self.emit_AtomicStoreI16Big(operands)
            }
            OpCode::AtomicStoreI32Little(operands) => {
                self.emit_AtomicStoreI32Little(operands)
            }
            OpCode::AtomicStoreI32Big(operands) => {
                self.emit_AtomicStoreI32Big(operands)
            }
            OpCode::AtomicStoreI64Little(operands) => {
                self.emit_AtomicStoreI64Little(operands)
            }
            OpCode::AtomicStoreI64Big(operands) => {
                self.emit_AtomicStoreI64Big(operands)
            }
            OpCode::AtomicCompareAndSwapI8(operands) => {
                self.emit_AtomicCompareAndSwapI8(operands)
            }
            OpCode::AtomicCompareAndSwapI16Little(operands) => {
                self.emit_AtomicCompareAndSwapI16Little(operands)
            }
            OpCode::AtomicCompareAndSwapI16Big(operands) => {
                self.emit_AtomicCompareAndSwapI16Big(operands)
            }
            OpCode::AtomicCompareAndSwapI32Little(operands) => {
                self.emit_AtomicCompareAndSwapI32Little(operands)
            }
            OpCode::AtomicCompareAndSwapI32Big(operands) => {
                self.emit_AtomicCompareAndSwapI32Big(operands)
            }
            OpCode::AtomicCompareAndSwapI64Little(operands) => {
                self.emit_AtomicCompareAndSwapI64Little(operands)
            }
            OpCode::AtomicCompareAndSwapI64Big(operands) => {
                self.emit_AtomicCompareAndSwapI64Big(operands)
            }
            OpCode::AtomicAddI8(operands) => self.emit_AtomicAddI8(operands),
            OpCode::AtomicAddI16Little(operands) => {
                self.emit_AtomicAddI16Little(operands)
            }
            OpCode::AtomicAddI16Big(operands) => {
                self.emit_AtomicAddI16Big(operands)
            }
            OpCode::AtomicAddI32Little(operands) => {
                self.emit_AtomicAddI32Little(operands)
            }
            OpCode::AtomicAddI32Big(operands) => {
                self.emit_AtomicAddI32Big(operands)
            }
            OpCode::AtomicAddI64Little(operands) => {
                self.emit_AtomicAddI64Little(operands)
            }
            OpCode::AtomicAddI64Big(operands) => {
                self.emit_AtomicAddI64Big(operands)
            }
            OpCode::AtomicSubI8(operands) => self.emit_AtomicSubI8(operands),
            OpCode::AtomicSubI16Little(operands) => {
                self.emit_AtomicSubI16Little(operands)
            }
            OpCode::AtomicSubI16Big(operands) => {
                self.emit_AtomicSubI16Big(operands)
            }
            OpCode::AtomicSubI32Little(operands) => {
                self.emit_AtomicSubI32Little(operands)
            }
            OpCode::AtomicSubI32Big(operands) => {
                self.emit_AtomicSubI32Big(operands)
            }
            OpCode::AtomicSubI64Little(operands) => {
                self.emit_AtomicSubI64Little(operands)
            }
            OpCode::AtomicSubI64Big(operands) => {
                self.emit_AtomicSubI64Big(operands)
            }
            OpCode::AtomicAndI8(operands) => self.emit_AtomicAndI8(operands),
            OpCode::AtomicAndI16Little(operands) => {
                self.emit_AtomicAndI16Little(operands)
            }
            OpCode::AtomicAndI16Big(operands) => {
                self.emit_AtomicAndI16Big(operands)
            }
            OpCode::AtomicAndI32Little(operands) => {
                self.emit_AtomicAndI32Little(operands)
            }
            OpCode::AtomicAndI32Big(operands) => {
                self.emit_AtomicAndI32Big(operands)
            }
            OpCode::AtomicAndI64Little(operands) => {
                self.emit_AtomicAndI64Little(operands)
            }
            OpCode::AtomicAndI64Big(operands) => {
                self.emit_AtomicAndI64Big(operands)
            }
            OpCode::AtomicNandI8(operands) => self.emit_AtomicNandI8(operands),
            OpCode::AtomicNandI16Little(operands) => {
                self.emit_AtomicNandI16Little(operands)
            }
            OpCode::AtomicNandI16Big(operands) => {
                self.emit_AtomicNandI16Big(operands)
            }
            OpCode::AtomicNandI32Little(operands) => {
                self.emit_AtomicNandI32Little(operands)
            }
            OpCode::AtomicNandI32Big(operands) => {
                self.emit_AtomicNandI32Big(operands)
            }
            OpCode::AtomicNandI64Little(operands) => {
                self.emit_AtomicNandI64Little(operands)
            }
            OpCode::AtomicNandI64Big(operands) => {
                self.emit_AtomicNandI64Big(operands)
            }
            OpCode::AtomicOrI8(operands) => self.emit_AtomicOrI8(operands),
            OpCode::AtomicOrI16Little(operands) => {
                self.emit_AtomicOrI16Little(operands)
            }
            OpCode::AtomicOrI16Big(operands) => {
                self.emit_AtomicOrI16Big(operands)
            }
            OpCode::AtomicOrI32Little(operands) => {
                self.emit_AtomicOrI32Little(operands)
            }
            OpCode::AtomicOrI32Big(operands) => {
                self.emit_AtomicOrI32Big(operands)
            }
            OpCode::AtomicOrI64Little(operands) => {
                self.emit_AtomicOrI64Little(operands)
            }
            OpCode::AtomicOrI64Big(operands) => {
                self.emit_AtomicOrI64Big(operands)
            }
            OpCode::AtomicXorI8(operands) => self.emit_AtomicXorI8(operands),
            OpCode::AtomicXorI16Little(operands) => {
                self.emit_AtomicXorI16Little(operands)
            }
            OpCode::AtomicXorI16Big(operands) => {
                self.emit_AtomicXorI16Big(operands)
            }
            OpCode::AtomicXorI32Little(operands) => {
                self.emit_AtomicXorI32Little(operands)
            }
            OpCode::AtomicXorI32Big(operands) => {
                self.emit_AtomicXorI32Big(operands)
            }
            OpCode::AtomicXorI64Little(operands) => {
                self.emit_AtomicXorI64Little(operands)
            }
            OpCode::AtomicXorI64Big(operands) => {
                self.emit_AtomicXorI64Big(operands)
            }
            OpCode::AtomicExchangeI8(operands) => {
                self.emit_AtomicExchangeI8(operands)
            }
            OpCode::AtomicExchangeI16Little(operands) => {
                self.emit_AtomicExchangeI16Little(operands)
            }
            OpCode::AtomicExchangeI16Big(operands) => {
                self.emit_AtomicExchangeI16Big(operands)
            }
            OpCode::AtomicExchangeI32Little(operands) => {
                self.emit_AtomicExchangeI32Little(operands)
            }
            OpCode::AtomicExchangeI32Big(operands) => {
                self.emit_AtomicExchangeI32Big(operands)
            }
            OpCode::AtomicExchangeI64Little(operands) => {
                self.emit_AtomicExchangeI64Little(operands)
            }
            OpCode::AtomicExchangeI64Big(operands) => {
                self.emit_AtomicExchangeI64Big(operands)
            }
            OpCode::AtomicSignedMinI8(operands) => {
                self.emit_AtomicSignedMinI8(operands)
            }
            OpCode::AtomicSignedMinI16Little(operands) => {
                self.emit_AtomicSignedMinI16Little(operands)
            }
            OpCode::AtomicSignedMinI16Big(operands) => {
                self.emit_AtomicSignedMinI16Big(operands)
            }
            OpCode::AtomicSignedMinI32Little(operands) => {
                self.emit_AtomicSignedMinI32Little(operands)
            }
            OpCode::AtomicSignedMinI32Big(operands) => {
                self.emit_AtomicSignedMinI32Big(operands)
            }
            OpCode::AtomicSignedMinI64Little(operands) => {
                self.emit_AtomicSignedMinI64Little(operands)
            }
            OpCode::AtomicSignedMinI64Big(operands) => {
                self.emit_AtomicSignedMinI64Big(operands)
            }
            OpCode::AtomicSignedMaxI8(operands) => {
                self.emit_AtomicSignedMaxI8(operands)
            }
            OpCode::AtomicSignedMaxI16Little(operands) => {
                self.emit_AtomicSignedMaxI16Little(operands)
            }
            OpCode::AtomicSignedMaxI16Big(operands) => {
                self.emit_AtomicSignedMaxI16Big(operands)
            }
            OpCode::AtomicSignedMaxI32Little(operands) => {
                self.emit_AtomicSignedMaxI32Little(operands)
            }
            OpCode::AtomicSignedMaxI32Big(operands) => {
                self.emit_AtomicSignedMaxI32Big(operands)
            }
            OpCode::AtomicSignedMaxI64Little(operands) => {
                self.emit_AtomicSignedMaxI64Little(operands)
            }
            OpCode::AtomicSignedMaxI64Big(operands) => {
                self.emit_AtomicSignedMaxI64Big(operands)
            }
            OpCode::AtomicUnsignedMinI8(operands) => {
                self.emit_AtomicUnsignedMinI8(operands)
            }
            OpCode::AtomicUnsignedMinI16Little(operands) => {
                self.emit_AtomicUnsignedMinI16Little(operands)
            }
            OpCode::AtomicUnsignedMinI16Big(operands) => {
                self.emit_AtomicUnsignedMinI16Big(operands)
            }
            OpCode::AtomicUnsignedMinI32Little(operands) => {
                self.emit_AtomicUnsignedMinI32Little(operands)
            }
            OpCode::AtomicUnsignedMinI32Big(operands) => {
                self.emit_AtomicUnsignedMinI32Big(operands)
            }
            OpCode::AtomicUnsignedMinI64Little(operands) => {
                self.emit_AtomicUnsignedMinI64Little(operands)
            }
            OpCode::AtomicUnsignedMinI64Big(operands) => {
                self.emit_AtomicUnsignedMinI64Big(operands)
            }
            OpCode::AtomicUnsignedMaxI8(operands) => {
                self.emit_AtomicUnsignedMaxI8(operands)
            }
            OpCode::AtomicUnsignedMaxI16Little(operands) => {
                self.emit_AtomicUnsignedMaxI16Little(operands)
            }
            OpCode::AtomicUnsignedMaxI16Big(operands) => {
                self.emit_AtomicUnsignedMaxI16Big(operands)
            }
            OpCode::AtomicUnsignedMaxI32Little(operands) => {
                self.emit_AtomicUnsignedMaxI32Little(operands)
            }
            OpCode::AtomicUnsignedMaxI32Big(operands) => {
                self.emit_AtomicUnsignedMaxI32Big(operands)
            }
            OpCode::AtomicUnsignedMaxI64Little(operands) => {
                self.emit_AtomicUnsignedMaxI64Little(operands)
            }
            OpCode::AtomicUnsignedMaxI64Big(operands) => {
                self.emit_AtomicUnsignedMaxI64Big(operands)
            }
            OpCode::AtomicFence(operands) => self.emit_AtomicFence(operands),
            OpCode::VectorSplat8X128(operands) => {
                self.emit_VectorSplat8X128(operands)
            }
            OpCode::VectorLoadX128(operands) => {
                self.emit_VectorLoadX128(operands)
            }
            OpCode::VectorStoreX128(operands) => {
                self.emit_VectorStoreX128(operands)
            }
            OpCode::VectorCompareEq8X128(operands) => {
                self.emit_VectorCompareEq8X128(operands)
            }
            OpCode::VectorAndX128(operands) => {
                self.emit_VectorAndX128(operands)
            }
            OpCode::VectorOrX128(operands) => self.emit_VectorOrX128(operands),
            OpCode::VectorBitmask8X128(operands) => {
                self.emit_VectorBitmask8X128(operands)
            }
            OpCode::VectorSwizzle8X128(operands) => {
                self.emit_VectorSwizzle8X128(operands)
            }
            OpCode::VectorShiftLeft8X128(operands) => {
                self.emit_VectorShiftLeft8X128(operands)
            }
            OpCode::VectorShiftRightUnsigned8X128(operands) => {
                self.emit_VectorShiftRightUnsigned8X128(operands)
            }
            OpCode::VectorShiftRightSigned8X128(operands) => {
                self.emit_VectorShiftRightSigned8X128(operands)
            }
            OpCode::VectorShuffle8X128(operands) => {
                self.emit_VectorShuffle8X128(operands)
            }
            OpCode::VectorCompareSlt8X128(operands) => {
                self.emit_VectorCompareSlt8X128(operands)
            }
            OpCode::VectorCompareSlteq8X128(operands) => {
                self.emit_VectorCompareSlteq8X128(operands)
            }
            OpCode::VectorCompareUlt8X128(operands) => {
                self.emit_VectorCompareUlt8X128(operands)
            }
            OpCode::VectorCompareUlteq8X128(operands) => {
                self.emit_VectorCompareUlteq8X128(operands)
            }
            OpCode::VectorSplat8X256(operands) => {
                self.emit_VectorSplat8X256(operands)
            }
            OpCode::VectorLoadX256(operands) => {
                self.emit_VectorLoadX256(operands)
            }
            OpCode::VectorStoreX256(operands) => {
                self.emit_VectorStoreX256(operands)
            }
            OpCode::VectorCompareEq8X256(operands) => {
                self.emit_VectorCompareEq8X256(operands)
            }
            OpCode::VectorAndX256(operands) => {
                self.emit_VectorAndX256(operands)
            }
            OpCode::VectorOrX256(operands) => self.emit_VectorOrX256(operands),
            OpCode::VectorBitmask8X256(operands) => {
                self.emit_VectorBitmask8X256(operands)
            }
            OpCode::VectorSwizzle8X256(operands) => {
                self.emit_VectorSwizzle8X256(operands)
            }
            OpCode::VectorShiftLeft8X256(operands) => {
                self.emit_VectorShiftLeft8X256(operands)
            }
            OpCode::VectorShiftRightUnsigned8X256(operands) => {
                self.emit_VectorShiftRightUnsigned8X256(operands)
            }
            OpCode::VectorShiftRightSigned8X256(operands) => {
                self.emit_VectorShiftRightSigned8X256(operands)
            }
            OpCode::VectorShuffle8X256(operands) => {
                self.emit_VectorShuffle8X256(operands)
            }
            OpCode::VectorSplat8X512(operands) => {
                self.emit_VectorSplat8X512(operands)
            }
            OpCode::VectorLoadX512(operands) => {
                self.emit_VectorLoadX512(operands)
            }
            OpCode::VectorStoreX512(operands) => {
                self.emit_VectorStoreX512(operands)
            }
            OpCode::VectorCompareEq8X512(operands) => {
                self.emit_VectorCompareEq8X512(operands)
            }
            OpCode::VectorAndX512(operands) => {
                self.emit_VectorAndX512(operands)
            }
            OpCode::VectorOrX512(operands) => self.emit_VectorOrX512(operands),
            OpCode::VectorBitmask8X512(operands) => {
                self.emit_VectorBitmask8X512(operands)
            }
            OpCode::VectorSwizzle8X512(operands) => {
                self.emit_VectorSwizzle8X512(operands)
            }
            OpCode::VectorShiftLeft8X512(operands) => {
                self.emit_VectorShiftLeft8X512(operands)
            }
            OpCode::VectorShiftRightUnsigned8X512(operands) => {
                self.emit_VectorShiftRightUnsigned8X512(operands)
            }
            OpCode::VectorShiftRightSigned8X512(operands) => {
                self.emit_VectorShiftRightSigned8X512(operands)
            }
            OpCode::VectorShuffle8X512(operands) => {
                self.emit_VectorShuffle8X512(operands)
            }
            OpCode::VectorLoadX128O64(operands) => {
                self.emit_VectorLoadX128O64(operands)
            }
            OpCode::VectorStoreX128O64(operands) => {
                self.emit_VectorStoreX128O64(operands)
            }
            OpCode::VectorLoadX256O64(operands) => {
                self.emit_VectorLoadX256O64(operands)
            }
            OpCode::VectorStoreX256O64(operands) => {
                self.emit_VectorStoreX256O64(operands)
            }
            OpCode::VectorLoadX512O64(operands) => {
                self.emit_VectorLoadX512O64(operands)
            }
            OpCode::VectorStoreX512O64(operands) => {
                self.emit_VectorStoreX512O64(operands)
            }
            OpCode::XLoad8U32O64(operands) => self.emit_XLoad8U32O64(operands),
            OpCode::XLoad8S32O64(operands) => self.emit_XLoad8S32O64(operands),
            OpCode::XLoad16LeU32O64(operands) => {
                self.emit_XLoad16LeU32O64(operands)
            }
            OpCode::XLoad16LeS32O64(operands) => {
                self.emit_XLoad16LeS32O64(operands)
            }
            OpCode::XLoad32LeO64(operands) => self.emit_XLoad32LeO64(operands),
            OpCode::XLoad64LeO64(operands) => self.emit_XLoad64LeO64(operands),
            OpCode::XStore8O64(operands) => self.emit_XStore8O64(operands),
            OpCode::XStore16LeO64(operands) => {
                self.emit_XStore16LeO64(operands)
            }
            OpCode::XStore32LeO64(operands) => {
                self.emit_XStore32LeO64(operands)
            }
            OpCode::XStore64LeO64(operands) => {
                self.emit_XStore64LeO64(operands)
            }
            OpCode::XLoad8U32G64(operands) => self.emit_XLoad8U32G64(operands),
            OpCode::XLoad8S32G64(operands) => self.emit_XLoad8S32G64(operands),
            OpCode::XLoad16LeU32G64(operands) => {
                self.emit_XLoad16LeU32G64(operands)
            }
            OpCode::XLoad16LeS32G64(operands) => {
                self.emit_XLoad16LeS32G64(operands)
            }
            OpCode::XLoad32LeG64(operands) => self.emit_XLoad32LeG64(operands),
            OpCode::XLoad64LeG64(operands) => self.emit_XLoad64LeG64(operands),
            OpCode::XStore8G64(operands) => self.emit_XStore8G64(operands),
            OpCode::XStore16LeG64(operands) => {
                self.emit_XStore16LeG64(operands)
            }
            OpCode::XStore32LeG64(operands) => {
                self.emit_XStore32LeG64(operands)
            }
            OpCode::XStore64LeG64(operands) => {
                self.emit_XStore64LeG64(operands)
            }
            OpCode::XLoad32LeS64O32(operands) => {
                self.emit_XLoad32LeS64O32(operands)
            }
            OpCode::XLoad32LeS64Z(operands) => {
                self.emit_XLoad32LeS64Z(operands)
            }
            OpCode::XLoad32LeS64G32(operands) => {
                self.emit_XLoad32LeS64G32(operands)
            }
            OpCode::XLoad32LeS64G32Bne(operands) => {
                self.emit_XLoad32LeS64G32Bne(operands)
            }
            OpCode::XLoad32LeS64O64(operands) => {
                self.emit_XLoad32LeS64O64(operands)
            }
            OpCode::XLoad32LeS64G64(operands) => {
                self.emit_XLoad32LeS64G64(operands)
            }
            OpCode::XLoad32BeS64O32(operands) => {
                self.emit_XLoad32BeS64O32(operands)
            }
            OpCode::VectorXorX128(operands) => {
                self.emit_VectorXorX128(operands)
            }
            OpCode::XLoad8U32X32(operands) => self.emit_XLoad8U32X32(operands),
            OpCode::XLoad8S32X32(operands) => self.emit_XLoad8S32X32(operands),
            OpCode::XLoad16LeU32X32(operands) => {
                self.emit_XLoad16LeU32X32(operands)
            }
            OpCode::XLoad16LeS32X32(operands) => {
                self.emit_XLoad16LeS32X32(operands)
            }
            OpCode::XLoad32LeX32(operands) => self.emit_XLoad32LeX32(operands),
            OpCode::XLoad64LeX32(operands) => self.emit_XLoad64LeX32(operands),
            OpCode::XLoad32LeS64X32(operands) => {
                self.emit_XLoad32LeS64X32(operands)
            }
            OpCode::XStore8X32(operands) => self.emit_XStore8X32(operands),
            OpCode::XStore16LeX32(operands) => {
                self.emit_XStore16LeX32(operands)
            }
            OpCode::XStore32LeX32(operands) => {
                self.emit_XStore32LeX32(operands)
            }
            OpCode::XStore64LeX32(operands) => {
                self.emit_XStore64LeX32(operands)
            }
            OpCode::XLoad8U32X64(operands) => self.emit_XLoad8U32X64(operands),
            OpCode::XLoad8S32X64(operands) => self.emit_XLoad8S32X64(operands),
            OpCode::XLoad16LeU32X64(operands) => {
                self.emit_XLoad16LeU32X64(operands)
            }
            OpCode::XLoad16LeS32X64(operands) => {
                self.emit_XLoad16LeS32X64(operands)
            }
            OpCode::XLoad32LeX64(operands) => self.emit_XLoad32LeX64(operands),
            OpCode::XLoad64LeX64(operands) => self.emit_XLoad64LeX64(operands),
            OpCode::XLoad32LeS64X64(operands) => {
                self.emit_XLoad32LeS64X64(operands)
            }
            OpCode::XStore8X64(operands) => self.emit_XStore8X64(operands),
            OpCode::XStore16LeX64(operands) => {
                self.emit_XStore16LeX64(operands)
            }
            OpCode::XStore32LeX64(operands) => {
                self.emit_XStore32LeX64(operands)
            }
            OpCode::XStore64LeX64(operands) => {
                self.emit_XStore64LeX64(operands)
            }
            OpCode::MemoryCopy(operands) => self.emit_MemoryCopy(operands),
            OpCode::MemoryMove(operands) => self.emit_MemoryMove(operands),
            OpCode::MemorySet(operands) => self.emit_MemorySet(operands),
            OpCode::MemoryCompare(operands) => {
                self.emit_MemoryCompare(operands)
            }
            OpCode::MemoryCopy8(operands) => self.emit_MemoryCopy8(operands),
            OpCode::MemoryCopy64(operands) => self.emit_MemoryCopy64(operands),
            OpCode::DataAddress(operands) => self.emit_DataAddress(operands),
            OpCode::FunctionAddress(operands) => {
                self.emit_FunctionAddress(operands)
            }
            OpCode::EpipeRunHost(operands) => self.emit_EpipeRunHost(operands),
            OpCode::RuntimeWorkRead(operands) => {
                self.emit_RuntimeWorkRead(operands)
            }
            OpCode::RuntimeWorkAbort(operands) => {
                self.emit_RuntimeWorkAbort(operands)
            }
            OpCode::RuntimeWorkWake(operands) => {
                self.emit_RuntimeWorkWake(operands)
            }
            OpCode::RuntimeWorkWakeCurrent(operands) => {
                self.emit_RuntimeWorkWakeCurrent(operands)
            }
            OpCode::PacketDataLoad8Abs(operands) => {
                self.emit_PacketDataLoad8Abs(operands)
            }
            OpCode::PacketDataLoad16BeAbs(operands) => {
                self.emit_PacketDataLoad16BeAbs(operands)
            }
            OpCode::PacketDataLoad32BeAbs(operands) => {
                self.emit_PacketDataLoad32BeAbs(operands)
            }
            OpCode::PacketDataLoad8Ind(operands) => {
                self.emit_PacketDataLoad8Ind(operands)
            }
            OpCode::PacketDataLoad16BeInd(operands) => {
                self.emit_PacketDataLoad16BeInd(operands)
            }
            OpCode::PacketDataLoad32BeInd(operands) => {
                self.emit_PacketDataLoad32BeInd(operands)
            }
            OpCode::PacketMacLoad8Abs(operands) => {
                self.emit_PacketMacLoad8Abs(operands)
            }
            OpCode::PacketMacLoad16BeAbs(operands) => {
                self.emit_PacketMacLoad16BeAbs(operands)
            }
            OpCode::PacketMacLoad32BeAbs(operands) => {
                self.emit_PacketMacLoad32BeAbs(operands)
            }
            OpCode::PacketMacLoad8Ind(operands) => {
                self.emit_PacketMacLoad8Ind(operands)
            }
            OpCode::PacketMacLoad16BeInd(operands) => {
                self.emit_PacketMacLoad16BeInd(operands)
            }
            OpCode::PacketMacLoad32BeInd(operands) => {
                self.emit_PacketMacLoad32BeInd(operands)
            }
            OpCode::PacketNetworkLoad8Abs(operands) => {
                self.emit_PacketNetworkLoad8Abs(operands)
            }
            OpCode::PacketNetworkLoad16BeAbs(operands) => {
                self.emit_PacketNetworkLoad16BeAbs(operands)
            }
            OpCode::PacketNetworkLoad32BeAbs(operands) => {
                self.emit_PacketNetworkLoad32BeAbs(operands)
            }
            OpCode::PacketNetworkLoad8Ind(operands) => {
                self.emit_PacketNetworkLoad8Ind(operands)
            }
            OpCode::PacketNetworkLoad16BeInd(operands) => {
                self.emit_PacketNetworkLoad16BeInd(operands)
            }
            OpCode::PacketNetworkLoad32BeInd(operands) => {
                self.emit_PacketNetworkLoad32BeInd(operands)
            }
            OpCode::PacketDataStart(operands) => {
                self.emit_PacketDataStart(operands)
            }
            OpCode::PacketDataEnd(operands) => {
                self.emit_PacketDataEnd(operands)
            }
            OpCode::PacketDataRange(operands) => {
                self.emit_PacketDataRange(operands)
            }
            OpCode::XSpill64(operands) => self.emit_XSpill64(operands),
            OpCode::XRestore64(operands) => self.emit_XRestore64(operands),
        }
    }
}

/// One machine, asked about one program.
///
/// Everything a machine answers without being handed a program is
/// [`Emitter`], and this is the rest: the two methods that walk a record.
/// The split carries meaning. `P` is a parameter of the trait, so a method
/// that leaves it unmentioned gives its own call nothing to infer it from,
/// and a machine carrying a blanket implementation over every `P` would
/// leave every one of the directives below ambiguous at method syntax.
/// Naming the two that read a program apart from the directives that leave
/// one alone is the type saying what holds.
pub trait Machine<P: Program + ?Sized = ()>: Emitter {
    /// Whether this machine takes a record whole through [`Self::region`].
    ///
    /// A machine that writes its bytes as each directive arrives answers
    /// `false`, and a backend walks every record into it step by step. A
    /// machine that takes a kernel whole (a GPU, a DPU, a tensor engine)
    /// answers `true`, and a backend hands each record over as one region
    /// and keeps the bytes [`Emitter::finish`] writes.
    const WHOLE: bool = false;

    /// Selects the instructions one whole record becomes.
    ///
    /// The default calls [`Self::select`] over the record's steps in turn.
    /// **Sequentiality is a property of this default, and the trait leaves it
    /// open**, which is what leaves room for a machine that takes a kernel
    /// whole: a GPU or a DPU overrides this and sees every step in the
    /// kernel at once.
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        let Regioning {
            into,
            program,
            record,
        } = regioning;
        let steps = program.length(record);
        let mut written = 0_usize;
        for index in 0..steps {
            let opcode =
                program.at(IrSite { record, index }).ok_or_else(|| {
                    error!(
                        InvalidData,
                        "record {record} names {steps} steps and has no \
                         step {index}"
                    )
                })?;
            let rest = into.get_mut(written..).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a record is lent room for {written} emits and needs \
                     more"
                )
            })?;
            written += self.select(Selecting {
                into: rest,
                opcode: &opcode,
            })?;
        }
        Ok(written)
    }

    /// Answers the most emits one record produces.
    ///
    /// The caller lends exactly this many, so the machine says how much room
    /// its own selection needs rather than the caller guessing. It is an upper
    /// bound rather than a count: a selection that comes in under it is
    /// ordinary, and one that would go over it is a machine that answered
    /// wrongly.
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize;

    /// Takes one entry into a record a warm-up stepped before the record is
    /// directed at this machine.
    ///
    /// A machine that lowers a record whole from the shapes its calls take (a
    /// tensor engine compiling device stages) reads the argument words and
    /// the guest bytes here. Every other machine directs a record from the
    /// program alone, and the default leaves it as it stands.
    #[inline]
    fn warmed(&mut self, _warmed: crate::warm::Warmed<'_, P>) -> Result<()> {
        Ok(())
    }
}

/// An exclusive borrow is the machine it borrows.
///
/// Every method here takes `&mut self`, so a borrow is the only way to hand a
/// machine on without moving it. This and the boxed implementation below are
/// what keep `dyn` a means of storage rather than one of passing: a runtime
/// holding unlike machines in one collection stores them as trait objects and
/// still hands each one to a backend by generic parameter, monomorphised.
///
/// Every method is forwarded, including the two the trait gives defaults for. A
/// borrow that inherited a default would answer differently from the machine it
/// borrows, a machine that overrode `emit_call_foreign` would silently stop
/// through the borrow.
impl<T: Emitter + ?Sized> Emitter for &mut T {
    /// The borrowed machine's own instruction, so a borrow selects into
    /// exactly what the value it borrows selects into.
    type Emit = T::Emit;

    /// The borrowed machine's own width, so a borrow and the value
    /// it borrows answer the same file length.
    const REGISTERS: usize = T::REGISTERS;

    ::polyasm_format::operator_table!(operator_forwarders);

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        (**self).emit_Nop(operands)
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        (**self).emit_Ret(operands)
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        (**self).emit_Call(operands)
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        (**self).emit_Call1(operands)
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        (**self).emit_Call2(operands)
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        (**self).emit_Call3(operands)
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        (**self).emit_Call4(operands)
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        (**self).emit_CallIndirect(operands)
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        (**self).emit_Jump(operands)
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        (**self).emit_BrIf(operands)
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfNot(operands)
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32(operands)
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64(operands)
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64(operands)
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64(operands)
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32U8(operands)
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64U8(operands)
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64U32(operands)
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        (**self).emit_BrTable32(operands)
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        (**self).emit_Xmov(operands)
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        (**self).emit_Xzero(operands)
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        (**self).emit_Xone(operands)
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst8(operands)
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst16(operands)
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst32(operands)
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst64(operands)
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32(operands)
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32U8(operands)
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32U32(operands)
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64(operands)
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64U8(operands)
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64U32(operands)
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmadd32(operands)
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Xmadd64(operands)
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32(operands)
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32U8(operands)
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32U32(operands)
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64(operands)
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64U8(operands)
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64U32(operands)
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        (**self).emit_XMul32(operands)
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul32S8(operands)
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul32S32(operands)
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        (**self).emit_XMul64(operands)
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul64S8(operands)
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul64S32(operands)
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        (**self).emit_Xctz32(operands)
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        (**self).emit_Xctz64(operands)
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        (**self).emit_Xclz32(operands)
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        (**self).emit_Xclz64(operands)
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xpopcnt32(operands)
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xpopcnt64(operands)
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xlowbits32U6(operands)
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xlowbits64U6(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_XaddBrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_XaddBrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xacc32U32(operands)
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xacc64U32(operands)
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xand32U32(operands)
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xand64U32(operands)
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotl32(operands)
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotl64(operands)
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotr32(operands)
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotr64(operands)
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl32(operands)
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32S(operands)
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32U(operands)
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl64(operands)
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64S(operands)
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64U(operands)
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl32U6(operands)
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32SU6(operands)
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32UU6(operands)
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl64U6(operands)
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64SU6(operands)
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64UU6(operands)
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        (**self).emit_Xneg32(operands)
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        (**self).emit_Xneg64(operands)
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xeq64(operands)
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xneq64(operands)
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xslt64(operands)
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xslteq64(operands)
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        (**self).emit_Xult64(operands)
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xulteq64(operands)
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xeq32(operands)
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xneq32(operands)
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xslt32(operands)
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xslteq32(operands)
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        (**self).emit_Xult32(operands)
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xulteq32(operands)
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgt32(operands)
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgteq32(operands)
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xugt32(operands)
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xugteq32(operands)
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgt64(operands)
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgteq64(operands)
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xugt64(operands)
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xugteq64(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64(operands)
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64(operands)
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32O32(operands)
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeO32(operands)
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeO32(operands)
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8O32(operands)
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeO32(operands)
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeO32(operands)
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeO32(operands)
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32Z(operands)
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeZ(operands)
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeZ(operands)
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8Z(operands)
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeZ(operands)
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeZ(operands)
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeZ(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G32(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG32(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG32(operands)
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G32(operands)
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG32(operands)
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG32(operands)
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG32(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G32Bne(operands)
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG32Bne(operands)
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        (**self).emit_PushFrame(operands)
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        (**self).emit_PopFrame(operands)
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        (**self).emit_PushFrameSave(operands)
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        (**self).emit_PopFrameRestore(operands)
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        (**self).emit_StackAlloc32(operands)
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        (**self).emit_StackFree32(operands)
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        (**self).emit_Zext8(operands)
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        (**self).emit_Zext16(operands)
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        (**self).emit_Zext32(operands)
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        (**self).emit_Sext8(operands)
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        (**self).emit_Sext16(operands)
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        (**self).emit_Sext32(operands)
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        (**self).emit_XAbs32(operands)
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        (**self).emit_XAbs64(operands)
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv32S(operands)
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv64S(operands)
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv32U(operands)
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv64U(operands)
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        (**self).emit_XRem32S(operands)
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        (**self).emit_XRem64S(operands)
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        (**self).emit_XRem32U(operands)
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        (**self).emit_XRem64U(operands)
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        (**self).emit_XBand32(operands)
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xband32S8(operands)
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xband32S32(operands)
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        (**self).emit_XBand64(operands)
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xband64S8(operands)
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xband64S32(operands)
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        (**self).emit_XBor32(operands)
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor32S8(operands)
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor32S32(operands)
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        (**self).emit_XBor64(operands)
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor64S8(operands)
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor64S32(operands)
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        (**self).emit_XBxor32(operands)
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor32S8(operands)
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor32S32(operands)
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        (**self).emit_XBxor64(operands)
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor64S8(operands)
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor64S32(operands)
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        (**self).emit_XBnot32(operands)
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        (**self).emit_XBnot64(operands)
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin32U(operands)
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin32S(operands)
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax32U(operands)
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax32S(operands)
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin64U(operands)
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin64S(operands)
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax64U(operands)
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax64S(operands)
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        (**self).emit_XSelect32(operands)
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        (**self).emit_XSelect64(operands)
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        (**self).emit_Trap(operands)
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        (**self).emit_CallIndirectHost(operands)
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        (**self).emit_Xpcadd(operands)
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        (**self).emit_XmovFp(operands)
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        (**self).emit_XmovLr(operands)
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap16(operands)
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap32(operands)
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap64(operands)
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32UoverflowTrap(operands)
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64UoverflowTrap(operands)
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        (**self).emit_XMulHi64S(operands)
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        (**self).emit_XMulHi64U(operands)
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbmask32(operands)
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        (**self).emit_Xbmask64(operands)
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16BeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16BeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32BeO32(operands)
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64BeO32(operands)
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16BeO32(operands)
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32BeO32(operands)
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32BeO32(operands)
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64BeO32(operands)
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32BeO32(operands)
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeO32(operands)
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeO32(operands)
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeO32(operands)
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeO64(operands)
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeO64(operands)
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeO64(operands)
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeO64(operands)
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeZ(operands)
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeZ(operands)
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeZ(operands)
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeZ(operands)
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeG32(operands)
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeG32(operands)
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeG32(operands)
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeG32(operands)
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128O32(operands)
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeO32(operands)
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128Z(operands)
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeZ(operands)
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128G32(operands)
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeG32(operands)
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        (**self).emit_Fmov(operands)
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        (**self).emit_Vmov(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastIntFromFloat32(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastIntFromFloat64(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastFloatFromInt32(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastFloatFromInt64(operands)
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        (**self).emit_FConst32(operands)
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        (**self).emit_FConst64(operands)
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        (**self).emit_Feq32(operands)
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        (**self).emit_Fneq32(operands)
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        (**self).emit_Flt32(operands)
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Flteq32(operands)
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        (**self).emit_Feq64(operands)
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        (**self).emit_Fneq64(operands)
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        (**self).emit_Flt64(operands)
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Flteq64(operands)
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        (**self).emit_FSelect32(operands)
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        (**self).emit_FSelect64(operands)
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF64(operands)
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromF32(operands)
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX32S(operands)
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX32U(operands)
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX64S(operands)
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX64U(operands)
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX32S(operands)
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX32U(operands)
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX64S(operands)
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX64U(operands)
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32S(operands)
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32U(operands)
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64S(operands)
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64U(operands)
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32S(operands)
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32U(operands)
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64S(operands)
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64U(operands)
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32SSat(operands)
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32USat(operands)
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64SSat(operands)
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64USat(operands)
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32SSat(operands)
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32USat(operands)
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64SSat(operands)
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64USat(operands)
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        (**self).emit_FCopySign32(operands)
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        (**self).emit_FCopySign64(operands)
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Fadd32(operands)
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsub32(operands)
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        (**self).emit_Fmul32(operands)
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        (**self).emit_Fdiv32(operands)
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        (**self).emit_Fmaximum32(operands)
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        (**self).emit_Fminimum32(operands)
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        (**self).emit_Ftrunc32(operands)
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        (**self).emit_Ffloor32(operands)
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        (**self).emit_Fceil32(operands)
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        (**self).emit_Fnearest32(operands)
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsqrt32(operands)
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        (**self).emit_Fexp32(operands)
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        (**self).emit_Fexp64(operands)
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        (**self).emit_Flog32(operands)
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        (**self).emit_Flog64(operands)
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsin32(operands)
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsin64(operands)
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        (**self).emit_Fcos32(operands)
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        (**self).emit_Fcos64(operands)
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        (**self).emit_Ftanh32(operands)
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        (**self).emit_Ftanh64(operands)
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        (**self).emit_Ferf32(operands)
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        (**self).emit_Ferf64(operands)
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        (**self).emit_Fround32(operands)
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        (**self).emit_Fround64(operands)
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        (**self).emit_Fpow32(operands)
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        (**self).emit_Fpow64(operands)
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF16(operands)
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromBf16(operands)
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF8E4m3(operands)
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF8E5m2(operands)
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F16FromF32(operands)
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_Bf16FromF32(operands)
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F8E4m3FromF32(operands)
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F8E5m2FromF32(operands)
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        (**self).emit_Fneg32(operands)
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        (**self).emit_Fabs32(operands)
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Fadd64(operands)
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsub64(operands)
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        (**self).emit_Fmul64(operands)
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        (**self).emit_Fdiv64(operands)
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        (**self).emit_Fmaximum64(operands)
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        (**self).emit_Fminimum64(operands)
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        (**self).emit_Ftrunc64(operands)
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        (**self).emit_Ffloor64(operands)
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        (**self).emit_Fceil64(operands)
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        (**self).emit_Fnearest64(operands)
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsqrt64(operands)
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        (**self).emit_Fneg64(operands)
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        (**self).emit_Fabs64(operands)
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        (**self).emit_Vconst128(operands)
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad8x8SZ(operands)
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad8x8UZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad16x4LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad16x4LeUZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad32x2LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad32x2LeUZ(operands)
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV8x16(operands)
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV16x8(operands)
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV32x4(operands)
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV64x2(operands)
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        (**self).emit_FExtractV32x4(operands)
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        (**self).emit_FExtractV64x2(operands)
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX8(operands)
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX16(operands)
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX32(operands)
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX64(operands)
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertF32(operands)
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertF64(operands)
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        (**self).emit_VShuffle(operands)
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd128(operands)
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub128(operands)
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xwidemul64S(operands)
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xwidemul64U(operands)
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI8(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI16Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI16Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI32Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI32Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI64Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI64Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI8(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI16Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI16Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI32Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI32Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI64Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI64Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI8(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI16Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI16Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI32Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI32Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI64Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI8(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI8(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI8(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI64Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI8(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI16Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI16Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI32Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI32Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI64Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI64Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI8(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI16Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI16Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI32Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI32Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI64Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI64Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI8(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI16Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI16Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI32Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI32Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI64Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI64Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI8(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI16Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI16Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI32Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI32Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI64Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicFence(operands)
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X128(operands)
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX128(operands)
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX128(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X128(operands)
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX128(operands)
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX128(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X128(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareSlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareSlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareUlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareUlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X256(operands)
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX256(operands)
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX256(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X256(operands)
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX256(operands)
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX256(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X256(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X256(operands)
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX512(operands)
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX512(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X512(operands)
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX512(operands)
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX512(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X512(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX128O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX128O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX256O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX256O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX512O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX512O64(operands)
    }

    #[inline]
    fn emit_SimdShlScalar(
        &mut self,
        operands: &crate::vector::SimdShlScalar,
    ) -> Result<()> {
        (**self).emit_SimdShlScalar(operands)
    }

    #[inline]
    fn emit_SimdShrScalar(
        &mut self,
        operands: &crate::vector::SimdShrScalar,
    ) -> Result<()> {
        (**self).emit_SimdShrScalar(operands)
    }

    #[inline]
    fn emit_SimdLoadUnaligned(
        &mut self,
        operands: &crate::vector::SimdLoadUnaligned,
    ) -> Result<()> {
        (**self).emit_SimdLoadUnaligned(operands)
    }

    #[inline]
    fn emit_SimdStoreUnaligned(
        &mut self,
        operands: &crate::vector::SimdStoreUnaligned,
    ) -> Result<()> {
        (**self).emit_SimdStoreUnaligned(operands)
    }

    #[inline]
    fn emit_SimdSwizzleDyn(
        &mut self,
        operands: &crate::vector::SimdSwizzleDyn,
    ) -> Result<()> {
        (**self).emit_SimdSwizzleDyn(operands)
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32O64(operands)
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeO64(operands)
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeO64(operands)
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8O64(operands)
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeO64(operands)
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeO64(operands)
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeO64(operands)
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G64(operands)
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G64(operands)
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG64(operands)
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG64(operands)
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G64(operands)
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG64(operands)
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG64(operands)
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G64(operands)
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32BeS64O32(operands)
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorXorX128(operands)
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32X32(operands)
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32X32(operands)
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeX32(operands)
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64X32(operands)
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8X32(operands)
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeX32(operands)
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeX32(operands)
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32X64(operands)
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32X64(operands)
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeX64(operands)
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeX64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64X64(operands)
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8X64(operands)
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeX64(operands)
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeX64(operands)
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeX64(operands)
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy(operands)
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryMove(operands)
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        (**self).emit_MemorySet(operands)
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCompare(operands)
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy8(operands)
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy64(operands)
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        (**self).emit_DataAddress(operands)
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        (**self).emit_FunctionAddress(operands)
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        (**self).emit_EpipeRunHost(operands)
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkRead(operands)
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkAbort(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkWake(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkWakeCurrent(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataStart(operands)
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataEnd(operands)
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataRange(operands)
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        (**self).emit_XSpill64(operands)
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        (**self).emit_XRestore64(operands)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        (**self).select(selecting)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        (**self).finish(finishing)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        (**self).emit_label(labeled)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn live(&mut self, registers: u32) {
        (**self).live(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn reaching(&mut self, registers: u32) {
        (**self).reaching(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn forwarded(&mut self, forwarding: Option<Forwarding>) {
        (**self).forwarded(forwarding)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn resident(&mut self, named: Residence<'_>) -> Result<()> {
        (**self).resident(named)
    }

    /// Forwards the floating-bank offer to the borrowed machine.
    #[inline]
    fn floating_resident(&mut self, named: Residence<'_>) -> Result<()> {
        (**self).floating_resident(named)
    }

    #[inline]
    fn floating_indexed_load(
        &mut self,
        load: FloatingIndexedLoad,
    ) -> Result<bool> {
        (**self).floating_indexed_load(load)
    }

    #[inline]
    fn private_storage(&mut self, required: bool) {
        (**self).private_storage(required)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn promote(&mut self, cell: Option<Promoted>) {
        (**self).promote(cell)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_cell(&mut self) {
        (**self).at_cell()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_cell(&mut self) {
        (**self).off_cell()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        (**self).pressure(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn joined(&mut self) {
        (**self).joined()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn entered_once(&mut self) {
        (**self).entered_once()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn counted(&mut self, registers: u32) {
        (**self).counted(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn on_chain(&mut self) {
        (**self).on_chain()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_chain(&mut self) {
        (**self).off_chain()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn on_loaded_base(&mut self) {
        (**self).on_loaded_base()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_loaded_base(&mut self) {
        (**self).off_loaded_base()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value held. This method is required, so the held
    /// implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        (**self).emit_call_foreign(called)
    }

    /// Forwards to the value held. The trait requires this method, so the
    /// held implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        (**self).emit_trap(trapped)
    }
}

/// A borrow walks the program the borrowed machine walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for &mut T {
    /// The borrowed machine's own answer, so a borrow is taken whole exactly
    /// when the machine it borrows is.
    const WHOLE: bool = T::WHOLE;

    /// Forwarded rather than inherited, so a borrow of a machine that takes a
    /// kernel whole keeps that machine's own walk over the sequential default.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        (**self).region(regioning)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        (**self).upper_bound(bounding)
    }

    /// Forwards to the machine behind it.
    #[inline]
    fn warmed(&mut self, warmed: crate::warm::Warmed<'_, P>) -> Result<()> {
        (**self).warmed(warmed)
    }
}

/// An owned box is the machine it holds.
///
/// The other half of keeping `dyn` to storage. A machine chosen at run time is
/// held in a box, and this is what lets one be passed on afterwards without
/// unwrapping it at every boundary. A box holds a sized machine alone
/// ([`Machine::REGISTERS`] is an associated constant, which keeps
/// `dyn Machine` out), and a heterogeneous set is a tuple of monomorphised
/// members instead.
///
/// Forwarding is total for the same reason as the borrow above.
impl<T: Emitter + ?Sized> Emitter for Box<T> {
    /// The held machine's own instruction, so a box selects into exactly what
    /// the value it holds selects into.
    type Emit = T::Emit;

    /// The held machine's own width, so a box and the value it holds
    /// answer the same file length.
    const REGISTERS: usize = T::REGISTERS;

    ::polyasm_format::operator_table!(operator_forwarders);

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        (**self).emit_Nop(operands)
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        (**self).emit_Ret(operands)
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        (**self).emit_Call(operands)
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        (**self).emit_Call1(operands)
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        (**self).emit_Call2(operands)
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        (**self).emit_Call3(operands)
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        (**self).emit_Call4(operands)
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        (**self).emit_CallIndirect(operands)
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        (**self).emit_Jump(operands)
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        (**self).emit_BrIf(operands)
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfNot(operands)
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32(operands)
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64(operands)
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64(operands)
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64(operands)
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32U8(operands)
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult32U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXeq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXslteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64U8(operands)
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXult64U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXulteq64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64U32(operands)
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        (**self).emit_BrTable32(operands)
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        (**self).emit_Xmov(operands)
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        (**self).emit_Xzero(operands)
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        (**self).emit_Xone(operands)
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst8(operands)
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst16(operands)
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst32(operands)
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        (**self).emit_Xconst64(operands)
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32(operands)
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32U8(operands)
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32U32(operands)
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64(operands)
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64U8(operands)
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64U32(operands)
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmadd32(operands)
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Xmadd64(operands)
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32(operands)
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32U8(operands)
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub32U32(operands)
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64(operands)
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64U8(operands)
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub64U32(operands)
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        (**self).emit_XMul32(operands)
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul32S8(operands)
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul32S32(operands)
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        (**self).emit_XMul64(operands)
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul64S8(operands)
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xmul64S32(operands)
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        (**self).emit_Xctz32(operands)
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        (**self).emit_Xctz64(operands)
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        (**self).emit_Xclz32(operands)
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        (**self).emit_Xclz64(operands)
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xpopcnt32(operands)
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xpopcnt64(operands)
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xlowbits32U6(operands)
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xlowbits64U6(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        (**self).emit_XaddBrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        (**self).emit_XaddBrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xacc32U32(operands)
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xacc64U32(operands)
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xand32U32(operands)
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        (**self).emit_Xand64U32(operands)
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotl32(operands)
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotl64(operands)
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotr32(operands)
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        (**self).emit_Xrotr64(operands)
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl32(operands)
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32S(operands)
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32U(operands)
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl64(operands)
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64S(operands)
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64U(operands)
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl32U6(operands)
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32SU6(operands)
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr32UU6(operands)
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshl64U6(operands)
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64SU6(operands)
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        (**self).emit_Xshr64UU6(operands)
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        (**self).emit_Xneg32(operands)
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        (**self).emit_Xneg64(operands)
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xeq64(operands)
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xneq64(operands)
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xslt64(operands)
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xslteq64(operands)
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        (**self).emit_Xult64(operands)
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xulteq64(operands)
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xeq32(operands)
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xneq32(operands)
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xslt32(operands)
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xslteq32(operands)
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        (**self).emit_Xult32(operands)
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xulteq32(operands)
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgt32(operands)
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgteq32(operands)
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        (**self).emit_Xugt32(operands)
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Xugteq32(operands)
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgt64(operands)
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xsgteq64(operands)
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        (**self).emit_Xugt64(operands)
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Xugteq64(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgt64(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXsgteq64(operands)
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugt64(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        (**self).emit_BrIfXugteq64(operands)
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32O32(operands)
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeO32(operands)
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeO32(operands)
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8O32(operands)
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeO32(operands)
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeO32(operands)
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeO32(operands)
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32Z(operands)
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeZ(operands)
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeZ(operands)
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8Z(operands)
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeZ(operands)
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeZ(operands)
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeZ(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G32(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG32(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG32(operands)
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G32(operands)
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG32(operands)
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG32(operands)
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG32(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G32Bne(operands)
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG32Bne(operands)
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        (**self).emit_PushFrame(operands)
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        (**self).emit_PopFrame(operands)
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        (**self).emit_PushFrameSave(operands)
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        (**self).emit_PopFrameRestore(operands)
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        (**self).emit_StackAlloc32(operands)
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        (**self).emit_StackFree32(operands)
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        (**self).emit_Zext8(operands)
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        (**self).emit_Zext16(operands)
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        (**self).emit_Zext32(operands)
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        (**self).emit_Sext8(operands)
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        (**self).emit_Sext16(operands)
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        (**self).emit_Sext32(operands)
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        (**self).emit_XAbs32(operands)
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        (**self).emit_XAbs64(operands)
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv32S(operands)
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv64S(operands)
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv32U(operands)
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        (**self).emit_XDiv64U(operands)
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        (**self).emit_XRem32S(operands)
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        (**self).emit_XRem64S(operands)
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        (**self).emit_XRem32U(operands)
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        (**self).emit_XRem64U(operands)
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        (**self).emit_XBand32(operands)
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xband32S8(operands)
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xband32S32(operands)
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        (**self).emit_XBand64(operands)
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xband64S8(operands)
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xband64S32(operands)
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        (**self).emit_XBor32(operands)
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor32S8(operands)
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor32S32(operands)
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        (**self).emit_XBor64(operands)
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor64S8(operands)
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbor64S32(operands)
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        (**self).emit_XBxor32(operands)
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor32S8(operands)
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor32S32(operands)
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        (**self).emit_XBxor64(operands)
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor64S8(operands)
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbxor64S32(operands)
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        (**self).emit_XBnot32(operands)
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        (**self).emit_XBnot64(operands)
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin32U(operands)
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin32S(operands)
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax32U(operands)
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax32S(operands)
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin64U(operands)
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmin64S(operands)
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax64U(operands)
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xmax64S(operands)
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        (**self).emit_XSelect32(operands)
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        (**self).emit_XSelect64(operands)
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        (**self).emit_Trap(operands)
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        (**self).emit_CallIndirectHost(operands)
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        (**self).emit_Xpcadd(operands)
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        (**self).emit_XmovFp(operands)
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        (**self).emit_XmovLr(operands)
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap16(operands)
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap32(operands)
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        (**self).emit_Bswap64(operands)
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd32UoverflowTrap(operands)
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd64UoverflowTrap(operands)
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        (**self).emit_XMulHi64S(operands)
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        (**self).emit_XMulHi64U(operands)
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        (**self).emit_Xbmask32(operands)
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        (**self).emit_Xbmask64(operands)
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16BeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16BeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32BeO32(operands)
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64BeO32(operands)
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16BeO32(operands)
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32BeO32(operands)
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32BeO32(operands)
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64BeO32(operands)
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32BeO32(operands)
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeO32(operands)
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeO32(operands)
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeO32(operands)
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeO64(operands)
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeO64(operands)
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeO64(operands)
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeO64(operands)
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeZ(operands)
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeZ(operands)
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeZ(operands)
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeZ(operands)
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload32LeG32(operands)
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fload64LeG32(operands)
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore32LeG32(operands)
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Fstore64LeG32(operands)
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128O32(operands)
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeO32(operands)
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128Z(operands)
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeZ(operands)
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad128G32(operands)
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        (**self).emit_Vstore128LeG32(operands)
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        (**self).emit_Fmov(operands)
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        (**self).emit_Vmov(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastIntFromFloat32(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastIntFromFloat64(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastFloatFromInt32(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_BitcastFloatFromInt64(operands)
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        (**self).emit_FConst32(operands)
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        (**self).emit_FConst64(operands)
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        (**self).emit_Feq32(operands)
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        (**self).emit_Fneq32(operands)
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        (**self).emit_Flt32(operands)
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        (**self).emit_Flteq32(operands)
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        (**self).emit_Feq64(operands)
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        (**self).emit_Fneq64(operands)
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        (**self).emit_Flt64(operands)
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        (**self).emit_Flteq64(operands)
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        (**self).emit_FSelect32(operands)
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        (**self).emit_FSelect64(operands)
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF64(operands)
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromF32(operands)
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX32S(operands)
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX32U(operands)
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX64S(operands)
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromX64U(operands)
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX32S(operands)
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX32U(operands)
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX64S(operands)
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        (**self).emit_F64FromX64U(operands)
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32S(operands)
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32U(operands)
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64S(operands)
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64U(operands)
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32S(operands)
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32U(operands)
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64S(operands)
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64U(operands)
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32SSat(operands)
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF32USat(operands)
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64SSat(operands)
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        (**self).emit_X32FromF64USat(operands)
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32SSat(operands)
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF32USat(operands)
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64SSat(operands)
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        (**self).emit_X64FromF64USat(operands)
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        (**self).emit_FCopySign32(operands)
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        (**self).emit_FCopySign64(operands)
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        (**self).emit_Fadd32(operands)
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsub32(operands)
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        (**self).emit_Fmul32(operands)
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        (**self).emit_Fdiv32(operands)
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        (**self).emit_Fmaximum32(operands)
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        (**self).emit_Fminimum32(operands)
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        (**self).emit_Ftrunc32(operands)
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        (**self).emit_Ffloor32(operands)
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        (**self).emit_Fceil32(operands)
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        (**self).emit_Fnearest32(operands)
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsqrt32(operands)
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        (**self).emit_Fexp32(operands)
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        (**self).emit_Fexp64(operands)
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        (**self).emit_Flog32(operands)
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        (**self).emit_Flog64(operands)
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        (**self).emit_Fsin32(operands)
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsin64(operands)
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        (**self).emit_Fcos32(operands)
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        (**self).emit_Fcos64(operands)
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        (**self).emit_Ftanh32(operands)
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        (**self).emit_Ftanh64(operands)
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        (**self).emit_Ferf32(operands)
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        (**self).emit_Ferf64(operands)
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        (**self).emit_Fround32(operands)
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        (**self).emit_Fround64(operands)
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        (**self).emit_Fpow32(operands)
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        (**self).emit_Fpow64(operands)
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF16(operands)
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromBf16(operands)
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF8E4m3(operands)
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        (**self).emit_F32FromF8E5m2(operands)
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F16FromF32(operands)
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_Bf16FromF32(operands)
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F8E4m3FromF32(operands)
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        (**self).emit_F8E5m2FromF32(operands)
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        (**self).emit_Fneg32(operands)
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        (**self).emit_Fabs32(operands)
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        (**self).emit_Fadd64(operands)
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsub64(operands)
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        (**self).emit_Fmul64(operands)
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        (**self).emit_Fdiv64(operands)
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        (**self).emit_Fmaximum64(operands)
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        (**self).emit_Fminimum64(operands)
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        (**self).emit_Ftrunc64(operands)
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        (**self).emit_Ffloor64(operands)
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        (**self).emit_Fceil64(operands)
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        (**self).emit_Fnearest64(operands)
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        (**self).emit_Fsqrt64(operands)
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        (**self).emit_Fneg64(operands)
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        (**self).emit_Fabs64(operands)
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        (**self).emit_Vconst128(operands)
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad8x8SZ(operands)
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad8x8UZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad16x4LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad16x4LeUZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad32x2LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        (**self).emit_VLoad32x2LeUZ(operands)
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV8x16(operands)
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV16x8(operands)
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV32x4(operands)
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        (**self).emit_XExtractV64x2(operands)
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        (**self).emit_FExtractV32x4(operands)
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        (**self).emit_FExtractV64x2(operands)
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX8(operands)
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX16(operands)
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX32(operands)
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertX64(operands)
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertF32(operands)
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        (**self).emit_VInsertF64(operands)
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        (**self).emit_VShuffle(operands)
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        (**self).emit_Xadd128(operands)
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        (**self).emit_Xsub128(operands)
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        (**self).emit_Xwidemul64S(operands)
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        (**self).emit_Xwidemul64U(operands)
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI8(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI16Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI16Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI32Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI32Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI64Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicLoadI64Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI8(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI16Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI16Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI32Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI32Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI64Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicStoreI64Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI8(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI16Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI16Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI32Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI32Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI64Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicCompareAndSwapI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI8(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAddI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI8(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSubI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI8(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicAndI64Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI8(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI16Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI16Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI32Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI32Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI64Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicNandI64Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI8(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI16Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI16Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI32Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI32Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI64Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicOrI64Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI8(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI16Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI16Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI32Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI32Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI64Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicXorI64Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI8(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI16Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI16Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI32Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI32Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI64Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicExchangeI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicSignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_AtomicUnsignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        (**self).emit_AtomicFence(operands)
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X128(operands)
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX128(operands)
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX128(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X128(operands)
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX128(operands)
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX128(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X128(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareSlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareSlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareUlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareUlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X256(operands)
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX256(operands)
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX256(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X256(operands)
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX256(operands)
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX256(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X256(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X256(operands)
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSplat8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX512(operands)
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX512(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorCompareEq8X512(operands)
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorAndX512(operands)
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorOrX512(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorBitmask8X512(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorSwizzle8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_VectorShiftLeft8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightUnsigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShiftRightSigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        (**self).emit_VectorShuffle8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX128O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX128O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX256O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX256O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorLoadX512O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        (**self).emit_VectorStoreX512O64(operands)
    }

    #[inline]
    fn emit_SimdShlScalar(
        &mut self,
        operands: &crate::vector::SimdShlScalar,
    ) -> Result<()> {
        (**self).emit_SimdShlScalar(operands)
    }

    #[inline]
    fn emit_SimdShrScalar(
        &mut self,
        operands: &crate::vector::SimdShrScalar,
    ) -> Result<()> {
        (**self).emit_SimdShrScalar(operands)
    }

    #[inline]
    fn emit_SimdLoadUnaligned(
        &mut self,
        operands: &crate::vector::SimdLoadUnaligned,
    ) -> Result<()> {
        (**self).emit_SimdLoadUnaligned(operands)
    }

    #[inline]
    fn emit_SimdStoreUnaligned(
        &mut self,
        operands: &crate::vector::SimdStoreUnaligned,
    ) -> Result<()> {
        (**self).emit_SimdStoreUnaligned(operands)
    }

    #[inline]
    fn emit_SimdSwizzleDyn(
        &mut self,
        operands: &crate::vector::SimdSwizzleDyn,
    ) -> Result<()> {
        (**self).emit_SimdSwizzleDyn(operands)
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32O64(operands)
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeO64(operands)
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeO64(operands)
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8O64(operands)
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeO64(operands)
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeO64(operands)
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeO64(operands)
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32G64(operands)
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32G64(operands)
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeG64(operands)
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeG64(operands)
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8G64(operands)
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeG64(operands)
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeG64(operands)
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeG64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64G64(operands)
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32BeS64O32(operands)
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        (**self).emit_VectorXorX128(operands)
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32X32(operands)
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32X32(operands)
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeX32(operands)
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64X32(operands)
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8X32(operands)
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeX32(operands)
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeX32(operands)
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8U32X64(operands)
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad8S32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeU32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad16LeS32X64(operands)
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeX64(operands)
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad64LeX64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        (**self).emit_XLoad32LeS64X64(operands)
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore8X64(operands)
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore16LeX64(operands)
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore32LeX64(operands)
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        (**self).emit_XStore64LeX64(operands)
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy(operands)
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryMove(operands)
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        (**self).emit_MemorySet(operands)
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCompare(operands)
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy8(operands)
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        (**self).emit_MemoryCopy64(operands)
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        (**self).emit_DataAddress(operands)
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        (**self).emit_FunctionAddress(operands)
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        (**self).emit_EpipeRunHost(operands)
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkRead(operands)
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkAbort(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkWake(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_RuntimeWorkWakeCurrent(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketDataLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketMacLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketNetworkLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataStart(operands)
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataEnd(operands)
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        (**self).emit_PacketDataRange(operands)
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        (**self).emit_XSpill64(operands)
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        (**self).emit_XRestore64(operands)
    }

    /// Forwards to the value held.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        (**self).select(selecting)
    }

    /// Forwards to the value held.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        (**self).finish(finishing)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        (**self).emit_label(labeled)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn live(&mut self, registers: u32) {
        (**self).live(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn reaching(&mut self, registers: u32) {
        (**self).reaching(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn forwarded(&mut self, forwarding: Option<Forwarding>) {
        (**self).forwarded(forwarding)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn resident(&mut self, named: Residence<'_>) -> Result<()> {
        (**self).resident(named)
    }

    /// Forwards the floating-bank offer to the borrowed machine.
    #[inline]
    fn floating_resident(&mut self, named: Residence<'_>) -> Result<()> {
        (**self).floating_resident(named)
    }

    #[inline]
    fn floating_indexed_load(
        &mut self,
        load: FloatingIndexedLoad,
    ) -> Result<bool> {
        (**self).floating_indexed_load(load)
    }

    #[inline]
    fn private_storage(&mut self, required: bool) {
        (**self).private_storage(required)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn promote(&mut self, cell: Option<Promoted>) {
        (**self).promote(cell)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_cell(&mut self) {
        (**self).at_cell()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_cell(&mut self) {
        (**self).off_cell()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        (**self).pressure(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn joined(&mut self) {
        (**self).joined()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn entered_once(&mut self) {
        (**self).entered_once()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn counted(&mut self, registers: u32) {
        (**self).counted(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn on_chain(&mut self) {
        (**self).on_chain()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_chain(&mut self) {
        (**self).off_chain()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn on_loaded_base(&mut self) {
        (**self).on_loaded_base()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn off_loaded_base(&mut self) {
        (**self).off_loaded_base()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value held. This method is required, so the held
    /// implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        (**self).emit_call_foreign(called)
    }

    /// Forwards to the value held. The trait requires this method, so the
    /// held implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        (**self).emit_trap(trapped)
    }
}

/// A box walks the program the machine it holds walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for Box<T> {
    /// The held machine's own answer, so a box is taken whole exactly when
    /// the machine it holds is.
    const WHOLE: bool = T::WHOLE;

    /// Forwarded rather than inherited, so a box holding a machine that takes
    /// a kernel whole keeps that machine's own walk over the sequential
    /// default.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        (**self).region(regioning)
    }

    /// Forwards to the value held.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        (**self).upper_bound(bounding)
    }

    /// Forwards to the machine behind it.
    #[inline]
    fn warmed(&mut self, warmed: crate::warm::Warmed<'_, P>) -> Result<()> {
        (**self).warmed(warmed)
    }
}

/// A machine made of an inner machine that writes its instructions and an
/// environment that runs them.
///
/// A machine is two halves, for the reason [`crate::environment`] gives: the
/// instructions it writes and the guest it enters. A crate that owns the
/// running half for an instruction set another crate writes (a kernel that
/// loads eBPF words, a process boundary that runs an executable) holds both
/// halves in its own machine type and answers this trait. [`composed_emitter`]
/// and [`composed_environment`] are the one generic delegation that writes
/// that type's [`Emitter`] and [`Environment`]: every directive and every
/// selection reaches the inner machine, and every question about the running
/// guest reaches the environment, `capabilities` included, because the
/// environment is the target a record runs on. The crate's own [`Machine`]
/// impl names the walk of its inner machine.
pub trait Composition {
    /// The machine that writes the instructions.
    type Emitting: Emitter;

    /// The environment that runs them.
    type Running: Environment;

    /// Answers the machine that writes the instructions.
    fn emitting(&self) -> &Self::Emitting;

    /// Answers the machine that writes the instructions, to be directed.
    fn emitting_mut(&mut self) -> &mut Self::Emitting;

    /// Answers the environment that runs them.
    fn running(&self) -> &Self::Running;

    /// Answers the environment that runs them, to be entered.
    fn running_mut(&mut self) -> &mut Self::Running;
}

/// Writes every item of [`Environment`] for a [`Composition`], each one
/// forwarded to [`Composition::running`].
///
/// Expanded inside the composition's own `impl Environment` block. Forwarding
/// is total for the reason the borrowing implementation of
/// [`crate::environment`] gives: a default that is a legitimate answer is one
/// a forwarding implementation writes out.
pub macro composed_environment() {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Composition::running(self).capabilities()
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        Composition::running_mut(self).linear()
    }

    #[inline]
    fn read_at(&mut self, ranged: crate::environment::Ranged) -> Option<&[u8]> {
        Composition::running_mut(self).read_at(ranged)
    }

    #[inline]
    fn write_at(
        &mut self,
        ranged: crate::environment::Ranged,
    ) -> Option<&mut [u8]> {
        Composition::running_mut(self).write_at(ranged)
    }

    #[inline]
    fn packet(
        &mut self,
        lookup: crate::packet::Lookup,
    ) -> Option<crate::packet::Context<'_>> {
        Composition::running_mut(self).packet(lookup)
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        Composition::running_mut(self).registers()
    }

    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        Composition::running_mut(self).floats()
    }

    #[inline]
    fn vectors(&mut self) -> Option<crate::environment::Vectors<'_>> {
        Composition::running_mut(self).vectors()
    }

    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        Composition::running_mut(self).enter(record)
    }

    #[inline]
    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        Composition::running_mut(self).offload(record, source_pc)
    }

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        Composition::running_mut(self).runtime_work(opcode, operand)
    }

    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        Composition::running_mut(self).retired(record, index);
    }

    #[inline]
    fn entered(&mut self, record: u32) {
        Composition::running_mut(self).entered(record);
    }

    #[inline]
    fn returned(&mut self) {
        Composition::running_mut(self).returned();
    }

    #[inline]
    fn call(
        &mut self,
        calling: crate::environment::Calling<'_>,
    ) -> Result<usize> {
        Composition::running_mut(self).call(calling)
    }
}

/// Writes every item of [`Emitter`] for a [`Composition`], each one
/// forwarded to [`Composition::emitting`].
///
/// Expanded inside the composition's own `impl Emitter` block, beside the
/// block's `Emit` and `REGISTERS`, which name the inner machine's own, so the
/// composition selects into exactly what its inner machine selects into and
/// answers the same file length. Forwarding is total for the reason the
/// borrowing implementation above gives.
pub macro composed_emitter() {
    ::polyasm_format::operator_table!(operator_composed);

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Nop(operands)
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ret(operands)
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Call(operands)
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Call1(operands)
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Call2(operands)
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Call3(operands)
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Call4(operands)
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_CallIndirect(operands)
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Jump(operands)
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIf(operands)
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfNot(operands)
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq32(operands)
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq64(operands)
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq64(operands)
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt64(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq64(operands)
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult64(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq64(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt32I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq32I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq32I32(operands)
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult32U8(operands)
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult32U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt32U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq32U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq32U32(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXeq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt64I32(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXslteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq64I8(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq64I32(operands)
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult64U8(operands)
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXult64U32(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXulteq64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt64U32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq64U8(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq64U32(operands)
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrTable32(operands)
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmov(operands)
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xzero(operands)
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xone(operands)
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xconst8(operands)
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xconst16(operands)
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xconst32(operands)
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xconst64(operands)
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd32(operands)
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd32U8(operands)
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd32U32(operands)
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd64(operands)
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd64U8(operands)
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd64U32(operands)
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmadd32(operands)
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmadd64(operands)
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub32(operands)
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub32U8(operands)
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub32U32(operands)
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub64(operands)
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub64U8(operands)
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub64U32(operands)
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XMul32(operands)
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmul32S8(operands)
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmul32S32(operands)
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XMul64(operands)
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmul64S8(operands)
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmul64S32(operands)
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xctz32(operands)
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xctz64(operands)
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xclz32(operands)
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xclz64(operands)
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xpopcnt32(operands)
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xpopcnt64(operands)
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xlowbits32U6(operands)
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xlowbits64U6(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XaddBrIfXneq32I32(operands)
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XaddBrIfXneq64I32(operands)
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xacc32U32(operands)
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xacc64U32(operands)
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xand32U32(operands)
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xand64U32(operands)
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xrotl32(operands)
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xrotl64(operands)
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xrotr32(operands)
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xrotr64(operands)
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshl32(operands)
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr32S(operands)
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr32U(operands)
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshl64(operands)
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr64S(operands)
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr64U(operands)
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshl32U6(operands)
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr32SU6(operands)
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr32UU6(operands)
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshl64U6(operands)
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr64SU6(operands)
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xshr64UU6(operands)
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xneg32(operands)
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xneg64(operands)
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xeq64(operands)
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xneq64(operands)
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xslt64(operands)
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xslteq64(operands)
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xult64(operands)
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xulteq64(operands)
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xeq32(operands)
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xneq32(operands)
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xslt32(operands)
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xslteq32(operands)
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xult32(operands)
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xulteq32(operands)
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsgt32(operands)
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsgteq32(operands)
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xugt32(operands)
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xugteq32(operands)
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsgt64(operands)
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsgteq64(operands)
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xugt64(operands)
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xugteq64(operands)
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt32(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq32(operands)
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt32(operands)
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq32(operands)
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgt64(operands)
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXsgteq64(operands)
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugt64(operands)
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BrIfXugteq64(operands)
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32O32(operands)
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeO32(operands)
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeO32(operands)
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8O32(operands)
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeO32(operands)
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeO32(operands)
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeO32(operands)
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32Z(operands)
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32Z(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeZ(operands)
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeZ(operands)
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8Z(operands)
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeZ(operands)
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeZ(operands)
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeZ(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32G32(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32G32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeG32(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeG32(operands)
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8G32(operands)
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeG32(operands)
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeG32(operands)
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeG32(operands)
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8G32Bne(operands)
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeG32Bne(operands)
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeG32Bne(operands)
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PushFrame(operands)
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PopFrame(operands)
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PushFrameSave(operands)
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PopFrameRestore(operands)
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_StackAlloc32(operands)
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_StackFree32(operands)
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Zext8(operands)
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Zext16(operands)
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Zext32(operands)
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Sext8(operands)
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Sext16(operands)
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Sext32(operands)
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XAbs32(operands)
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XAbs64(operands)
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XDiv32S(operands)
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XDiv64S(operands)
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XDiv32U(operands)
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XDiv64U(operands)
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XRem32S(operands)
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XRem64S(operands)
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XRem32U(operands)
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XRem64U(operands)
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBand32(operands)
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xband32S8(operands)
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xband32S32(operands)
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBand64(operands)
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xband64S8(operands)
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xband64S32(operands)
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBor32(operands)
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbor32S8(operands)
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbor32S32(operands)
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBor64(operands)
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbor64S8(operands)
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbor64S32(operands)
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBxor32(operands)
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbxor32S8(operands)
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbxor32S32(operands)
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBxor64(operands)
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbxor64S8(operands)
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbxor64S32(operands)
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBnot32(operands)
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XBnot64(operands)
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmin32U(operands)
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmin32S(operands)
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmax32U(operands)
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmax32S(operands)
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmin64U(operands)
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmin64S(operands)
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmax64U(operands)
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xmax64S(operands)
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XSelect32(operands)
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XSelect64(operands)
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Trap(operands)
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_CallIndirectHost(operands)
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xpcadd(operands)
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XmovFp(operands)
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XmovLr(operands)
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Bswap16(operands)
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Bswap32(operands)
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Bswap64(operands)
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd32UoverflowTrap(operands)
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd64UoverflowTrap(operands)
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XMulHi64S(operands)
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XMulHi64U(operands)
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbmask32(operands)
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xbmask64(operands)
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16BeU32O32(operands)
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16BeS32O32(operands)
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32BeO32(operands)
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64BeO32(operands)
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16BeO32(operands)
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32BeO32(operands)
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload32BeO32(operands)
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload64BeO32(operands)
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore32BeO32(operands)
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore64BeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload32LeO32(operands)
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload64LeO32(operands)
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore32LeO32(operands)
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore64LeO32(operands)
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload32LeO64(operands)
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload64LeO64(operands)
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore32LeO64(operands)
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore64LeO64(operands)
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload32LeZ(operands)
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload64LeZ(operands)
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore32LeZ(operands)
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore64LeZ(operands)
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload32LeG32(operands)
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fload64LeG32(operands)
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore32LeG32(operands)
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fstore64LeG32(operands)
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad128O32(operands)
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Vstore128LeO32(operands)
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad128Z(operands)
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Vstore128LeZ(operands)
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad128G32(operands)
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Vstore128LeG32(operands)
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fmov(operands)
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Vmov(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BitcastIntFromFloat32(operands)
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BitcastIntFromFloat64(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BitcastFloatFromInt32(operands)
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_BitcastFloatFromInt64(operands)
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FConst32(operands)
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FConst64(operands)
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Feq32(operands)
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fneq32(operands)
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flt32(operands)
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flteq32(operands)
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Feq64(operands)
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fneq64(operands)
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flt64(operands)
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flteq64(operands)
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FSelect32(operands)
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FSelect64(operands)
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromF64(operands)
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F64FromF32(operands)
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromX32S(operands)
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromX32U(operands)
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromX64S(operands)
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromX64U(operands)
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F64FromX32S(operands)
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F64FromX32U(operands)
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F64FromX64S(operands)
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F64FromX64U(operands)
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF32S(operands)
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF32U(operands)
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF64S(operands)
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF64U(operands)
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF32S(operands)
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF32U(operands)
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF64S(operands)
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF64U(operands)
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF32SSat(operands)
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF32USat(operands)
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF64SSat(operands)
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X32FromF64USat(operands)
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF32SSat(operands)
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF32USat(operands)
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF64SSat(operands)
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_X64FromF64USat(operands)
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FCopySign32(operands)
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FCopySign64(operands)
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fadd32(operands)
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsub32(operands)
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fmul32(operands)
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fdiv32(operands)
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fmaximum32(operands)
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fminimum32(operands)
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ftrunc32(operands)
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ffloor32(operands)
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fceil32(operands)
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fnearest32(operands)
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsqrt32(operands)
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fexp32(operands)
    }

    #[inline]
    fn emit_Fexp64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fexp64(operands)
    }

    #[inline]
    fn emit_Flog32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flog32(operands)
    }

    #[inline]
    fn emit_Flog64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flog64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Flog64(operands)
    }

    #[inline]
    fn emit_Fsin32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsin32(operands)
    }

    #[inline]
    fn emit_Fsin64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsin64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsin64(operands)
    }

    #[inline]
    fn emit_Fcos32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fcos32(operands)
    }

    #[inline]
    fn emit_Fcos64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fcos64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fcos64(operands)
    }

    #[inline]
    fn emit_Ftanh32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ftanh32(operands)
    }

    #[inline]
    fn emit_Ftanh64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftanh64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ftanh64(operands)
    }

    #[inline]
    fn emit_Ferf32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ferf32(operands)
    }

    #[inline]
    fn emit_Ferf64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ferf64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ferf64(operands)
    }

    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fround32(operands)
    }

    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fround64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fround64(operands)
    }

    #[inline]
    fn emit_Fpow32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fpow32(operands)
    }

    #[inline]
    fn emit_Fpow64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fpow64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fpow64(operands)
    }

    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromF16(operands)
    }

    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromBf16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromBf16(operands)
    }

    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromF8E4m3(operands)
    }

    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F32FromF8E5m2(operands)
    }

    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F16FromF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F16FromF32(operands)
    }

    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Bf16FromF32(operands)
    }

    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F8E4m3FromF32(operands)
    }

    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_F8E5m2FromF32(operands)
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fneg32(operands)
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fabs32(operands)
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fadd64(operands)
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsub64(operands)
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fmul64(operands)
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fdiv64(operands)
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fmaximum64(operands)
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fminimum64(operands)
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ftrunc64(operands)
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Ffloor64(operands)
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fceil64(operands)
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fnearest64(operands)
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fsqrt64(operands)
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fneg64(operands)
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Fabs64(operands)
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Vconst128(operands)
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad8x8SZ(operands)
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad8x8UZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad16x4LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad16x4LeUZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad32x2LeSZ(operands)
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VLoad32x2LeUZ(operands)
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XExtractV8x16(operands)
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XExtractV16x8(operands)
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XExtractV32x4(operands)
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XExtractV64x2(operands)
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FExtractV32x4(operands)
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FExtractV64x2(operands)
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertX8(operands)
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertX16(operands)
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertX32(operands)
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertX64(operands)
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertF32(operands)
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VInsertF64(operands)
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VShuffle(operands)
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xadd128(operands)
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xsub128(operands)
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xwidemul64S(operands)
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_Xwidemul64U(operands)
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI8(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI16Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI16Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI32Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI32Big(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI64Little(operands)
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicLoadI64Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI8(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI16Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI16Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI32Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI32Big(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI64Little(operands)
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicStoreI64Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI8(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI16Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI16Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI32Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI32Big(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI64Little(operands)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicCompareAndSwapI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI8(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAddI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI8(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSubI64Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI8(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI16Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI16Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI32Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI32Big(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI64Little(operands)
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicAndI64Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI8(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI16Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI16Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI32Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI32Big(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI64Little(operands)
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicNandI64Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI8(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI16Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI16Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI32Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI32Big(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI64Little(operands)
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicOrI64Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI8(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI16Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI16Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI32Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI32Big(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI64Little(operands)
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicXorI64Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI8(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI16Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI16Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI32Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI32Big(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI64Little(operands)
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicExchangeI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicSignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMinI64Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI8(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI16Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI16Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI32Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI32Big(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI64Little(operands)
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicUnsignedMaxI64Big(operands)
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_AtomicFence(operands)
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSplat8X128(operands)
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX128(operands)
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX128(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareEq8X128(operands)
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorAndX128(operands)
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorOrX128(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorBitmask8X128(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSwizzle8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftLeft8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightUnsigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightSigned8X128(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShuffle8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareSlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareSlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareUlt8X128(operands)
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareUlteq8X128(operands)
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSplat8X256(operands)
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX256(operands)
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX256(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareEq8X256(operands)
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorAndX256(operands)
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorOrX256(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorBitmask8X256(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSwizzle8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftLeft8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightUnsigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightSigned8X256(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShuffle8X256(operands)
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSplat8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX512(operands)
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX512(operands)
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorCompareEq8X512(operands)
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorAndX512(operands)
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorOrX512(operands)
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorBitmask8X512(operands)
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorSwizzle8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftLeft8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightUnsigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShiftRightSigned8X512(operands)
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorShuffle8X512(operands)
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX128O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX128O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX256O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX256O64(operands)
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorLoadX512O64(operands)
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorStoreX512O64(operands)
    }

    #[inline]
    fn emit_SimdShlScalar(
        &mut self,
        operands: &crate::vector::SimdShlScalar,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_SimdShlScalar(operands)
    }

    #[inline]
    fn emit_SimdShrScalar(
        &mut self,
        operands: &crate::vector::SimdShrScalar,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_SimdShrScalar(operands)
    }

    #[inline]
    fn emit_SimdLoadUnaligned(
        &mut self,
        operands: &crate::vector::SimdLoadUnaligned,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_SimdLoadUnaligned(operands)
    }

    #[inline]
    fn emit_SimdStoreUnaligned(
        &mut self,
        operands: &crate::vector::SimdStoreUnaligned,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_SimdStoreUnaligned(operands)
    }

    #[inline]
    fn emit_SimdSwizzleDyn(
        &mut self,
        operands: &crate::vector::SimdSwizzleDyn,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_SimdSwizzleDyn(operands)
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32O64(operands)
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32O64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeO64(operands)
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeO64(operands)
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8O64(operands)
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeO64(operands)
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeO64(operands)
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeO64(operands)
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32G64(operands)
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32G64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32G64(operands)
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeG64(operands)
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeG64(operands)
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8G64(operands)
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeG64(operands)
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeG64(operands)
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeG64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64O32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64Z(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64G32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64G32Bne(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64O64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64G64(operands)
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32BeS64O32(operands)
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_VectorXorX128(operands)
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32X32(operands)
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32X32(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32X32(operands)
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeX32(operands)
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64X32(operands)
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8X32(operands)
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeX32(operands)
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeX32(operands)
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeX32(operands)
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8U32X64(operands)
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad8S32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeU32X64(operands)
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad16LeS32X64(operands)
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeX64(operands)
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad64LeX64(operands)
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XLoad32LeS64X64(operands)
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore8X64(operands)
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore16LeX64(operands)
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore32LeX64(operands)
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XStore64LeX64(operands)
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemoryCopy(operands)
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemoryMove(operands)
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemorySet(operands)
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemoryCompare(operands)
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemoryCopy8(operands)
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_MemoryCopy64(operands)
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_DataAddress(operands)
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_FunctionAddress(operands)
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_EpipeRunHost(operands)
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_RuntimeWorkRead(operands)
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_RuntimeWorkAbort(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_RuntimeWorkWake(operands)
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_RuntimeWorkWakeCurrent(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketMacLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad8Abs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad16BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad32BeAbs(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad8Ind(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad16BeInd(operands)
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketNetworkLoad32BeInd(operands)
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataStart(operands)
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataEnd(operands)
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_PacketDataRange(operands)
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XSpill64(operands)
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        Composition::emitting_mut(self).emit_XRestore64(operands)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        Composition::emitting(self).select(selecting)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        Composition::emitting(self).finish(finishing)
    }

    /// Forwards to the inner machine. The trait requires this method, so the
    /// inner machine always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        Composition::emitting_mut(self).open(record)
    }

    /// Forwards to the inner machine. The trait requires this method, so the
    /// inner machine always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        Composition::emitting_mut(self).close()
    }

    /// Forwards to the inner machine. The trait requires this method, so the
    /// inner machine always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        Composition::emitting_mut(self).emit_label(labeled)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn live(&mut self, registers: u32) {
        Composition::emitting_mut(self).live(registers)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn reaching(&mut self, registers: u32) {
        Composition::emitting_mut(self).reaching(registers)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn forwarded(&mut self, forwarding: Option<Forwarding>) {
        Composition::emitting_mut(self).forwarded(forwarding)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn resident(&mut self, named: Residence<'_>) -> Result<()> {
        Composition::emitting_mut(self).resident(named)
    }

    /// Forwards the floating-bank offer to the inner machine.
    #[inline]
    fn floating_resident(&mut self, named: Residence<'_>) -> Result<()> {
        Composition::emitting_mut(self).floating_resident(named)
    }

    #[inline]
    fn floating_indexed_load(
        &mut self,
        load: FloatingIndexedLoad,
    ) -> Result<bool> {
        Composition::emitting_mut(self).floating_indexed_load(load)
    }

    #[inline]
    fn private_storage(&mut self, required: bool) {
        Composition::emitting_mut(self).private_storage(required)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn promote(&mut self, cell: Option<Promoted>) {
        Composition::emitting_mut(self).promote(cell)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn at_cell(&mut self) {
        Composition::emitting_mut(self).at_cell()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn off_cell(&mut self) {
        Composition::emitting_mut(self).off_cell()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        Composition::emitting_mut(self).pressure(registers)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn joined(&mut self) {
        Composition::emitting_mut(self).joined()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn entered_once(&mut self) {
        Composition::emitting_mut(self).entered_once()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn counted(&mut self, registers: u32) {
        Composition::emitting_mut(self).counted(registers)
    }

    /// Forwards to the inner machine.
    #[inline]
    fn on_chain(&mut self) {
        Composition::emitting_mut(self).on_chain()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn off_chain(&mut self) {
        Composition::emitting_mut(self).off_chain()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn on_loaded_base(&mut self) {
        Composition::emitting_mut(self).on_loaded_base()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn off_loaded_base(&mut self) {
        Composition::emitting_mut(self).off_loaded_base()
    }

    /// Forwards to the inner machine.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        Composition::emitting_mut(self).at_pc(pc)
    }

    /// Forwards to the inner machine. The trait requires this method, so the
    /// inner machine always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        Composition::emitting_mut(self).emit_call_foreign(called)
    }

    /// Forwards to the inner machine. The trait requires this method, so the
    /// inner machine always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        Composition::emitting_mut(self).emit_trap(trapped)
    }
}

/// A set of unlike machines, held as a tuple.
///
/// A backend drives several machines at once, and the slice that would say so
/// (`&mut [&mut dyn Machine]`) stays unwritable: [`Machine::REGISTERS`] and
/// [`Machine::Emit`] are associated items, so every machine is outside object
/// safety. A tuple says it instead, and says it better: every member is
/// monomorphised, which machines a compilation holds is written in its type,
/// and a combination that misfits is a compile error, well before run time.
///
/// The members meet at bytes because [`Machine::Emit`] differs from one to
/// the next. Each member selects with its own emit type and writes its own
/// bytes through [`Machine::finish`], and what crosses this trait's surface is
/// what every target has in common.
pub trait Machines<P: Program + ?Sized> {
    /// How many machines this set holds.
    ///
    /// A `u16` because it indexes [`crate::placement::Placed::Machine`], and an
    /// associated constant because the count is the tuple's own shape: a
    /// caller passing a different one would pass an unchecked one.
    const COUNT: u16;

    /// Answers what the machine at one index says of itself, and nothing for
    /// an index outside this set.
    ///
    /// A placement is handed these in index order, so the answer at `index` is
    /// what [`crate::placement::Placed::Machine`] carrying that index means.
    ///
    /// An [`Option`], because a set of two machines has no third, and *no
    /// machine* and *a machine that spells nothing* are two statements. The
    /// empty capability set is an answer a member genuinely gives (a machine
    /// that claims no extension says exactly that), so a set answering it for
    /// an absent index would make the two one, and a caller walking one index
    /// past the end would read an absent member as a member that does
    /// nothing.
    fn capabilities(&self, index: u16) -> Option<Capabilities>;

    /// Hands the machine at one index to `member`, monomorphised.
    ///
    /// The road a directive takes. A machine that writes its bytes as each
    /// directive arrives is walked step by step, and a walk names the machine
    /// it directs by type, so the member is lent to `member` as its own type
    /// rather than read through a selection it would stop.
    fn direct<V>(&mut self, index: u16, member: V) -> Result<V::Answer>
    where
        V: Member<P>;

    /// Writes one record's bytes for the machine at one index.
    ///
    /// The road a record takes whole. The member is asked how much room its
    /// selection needs, is lent exactly that, selects the record into it, and
    /// writes the bytes; the emit type stays inside the member, which is what
    /// lets unlike machines stand in one collection at all.
    fn region(&self, directed: Directed<'_, P>) -> Result<usize>;
}

/// What is done with one member of a [`Machines`] set, whatever its type.
///
/// A set holds unlike machines and no machine is object-safe, so a member is
/// reached by handing the set this and letting it call back with the member
/// at its own type. [`Machines::direct`] is that call.
pub trait Member<P: Program + ?Sized> {
    /// What doing it answers.
    type Answer;

    /// Does it with the member the set holds at the index asked for.
    fn with<M>(self, machine: &mut M) -> Result<Self::Answer>
    where
        M: Machine<P>;
}

/// The set that holds no machine.
///
/// The unit type again, and the empty set is what it means here: a
/// compilation offering nothing has [`Machines::COUNT`] of zero, so a walk
/// over the set does nothing and a placement is offered nothing to choose.
impl<P: Program + ?Sized> Machines<P> for () {
    /// No machines, so no index names one.
    const COUNT: u16 = 0;

    /// Answers nothing at every index, because this set holds no machine for
    /// any index to name.
    #[inline]
    fn capabilities(&self, _index: u16) -> Option<Capabilities> {
        None
    }

    /// Stops, because an empty set has no member to lend.
    #[inline]
    fn direct<V>(&mut self, index: u16, _member: V) -> Result<V::Answer>
    where
        V: Member<P>,
    {
        bail!(
            InvalidInput,
            "a record is directed at machine {index} of a set that holds none"
        )
    }

    /// Stops, because an empty set has no member to direct a record into.
    ///
    /// A stop rather than a zero: a caller that reached here is told by a
    /// placement to put a record somewhere, and the set holds nowhere for it.
    #[inline]
    fn region(&self, directed: Directed<'_, P>) -> Result<usize> {
        let Directed {
            into: _into,
            index,
            program: _program,
            record: _record,
        } = directed;
        bail!(
            InvalidInput,
            "a record is directed at machine {index} of a set that holds none"
        )
    }
}

/// One record written through one machine, lent what that machine asked for.
pub struct WrittenThrough<'a, P: ?Sized, M: ?Sized> {
    /// The bytes the record is written into.
    pub into: &'a mut [u8],
    /// The machine that selects and writes.
    pub machine: &'a M,
    /// The program the record belongs to.
    pub program: &'a P,
    /// Which record of it is written.
    pub record: u32,
}

/// Writes one record's bytes through one machine, lending it what it asked
/// for.
///
/// The one place the lending terms are spelled: the machine answers
/// [`Machine::upper_bound`], is lent exactly that many emits, selects into
/// them and writes the bytes. Every member of every tuple below goes through
/// here, and so does a backend handing a record whole to a machine that
/// takes one, so nothing lends one machine differently from another.
pub fn written_through<P, M>(written: WrittenThrough<'_, P, M>) -> Result<usize>
where
    P: Program + ?Sized,
    M: Machine<P> + ?Sized,
{
    let WrittenThrough {
        into,
        machine,
        program,
        record,
    } = written;
    let bound = machine.upper_bound(Bounding { program, record });
    let mut emits = vec![M::Emit::default(); bound];
    let selected = machine.region(Regioning {
        into: &mut emits,
        program,
        record,
    })?;
    let selected = emits.get(..selected).ok_or_else(|| {
        error!(
            InvalidData,
            "a machine selected more than the {bound} emits it said record \
             {record} would take"
        )
    })?;
    machine.finish(Finishing {
        emits: selected,
        into,
    })
}

/// Writes the tuple implementations of [`Machines`].
///
/// One arity per invocation, each naming its members by index. A macro rather
/// than four copies, because the four differ only in how many members they
/// walk and a copy would be four places for one rule to be got wrong.
macro machines($count:expr; $(($index:tt, $member:ident)),+) {
    impl<P: Program + ?Sized, $($member: Machine<P>),+> Machines<P>
        for ($($member,)+)
    {
        /// How many machines this tuple holds, which is its arity.
        const COUNT: u16 = $count;

        /// Answers the member at `index`, and nothing where the tuple has
        /// no such member.
        #[inline]
        fn capabilities(&self, index: u16) -> Option<Capabilities> {
            match index {
                $($index => Some(
                    Environment::capabilities(&self.$index)
                ),)+
                _ => None,
            }
        }

        /// Lends the member at `index` at its own type.
        #[inline]
        fn direct<V>(&mut self, index: u16, member: V) -> Result<V::Answer>
        where
            V: Member<P>,
        {
            match index {
                $($index => member.with(&mut self.$index),)+
                _ => bail!(
                    InvalidInput,
                    "a record is directed at machine {index} of a set \
                     that holds {}",
                    <Self as Machines<P>>::COUNT
                ),
            }
        }

        /// Directs the record into the member at `index`.
        #[inline]
        fn region(&self, directed: Directed<'_, P>) -> Result<usize> {
            let Directed { into, index, program, record } = directed;
            match index {
                $($index => written_through(WrittenThrough {
                    into,
                    machine: &self.$index,
                    program,
                    record,
                }),)+
                _ => bail!(
                    InvalidInput,
                    "a record is directed at machine {index} of a set \
                     that holds {}",
                    <Self as Machines<P>>::COUNT
                ),
            }
        }
    }
}

machines!(1; (0, M0));

machines!(2; (0, M0), (1, M1));

machines!(3; (0, M0), (1, M1), (2, M2));

machines!(4; (0, M0), (1, M1), (2, M2), (3, M3));
