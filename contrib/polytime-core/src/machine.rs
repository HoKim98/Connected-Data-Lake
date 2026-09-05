//! What one runtime module asks of the machine, and what emits for it.
//!
//! The runtime is one crate per concern and they meet only here. A machine is
//! where hardware dependency lives: it holds the file and the memory, it runs
//! a record, and **it is what emits actual machine code**. A
//! [`crate::backend::Backend`] walks PolyASM and directs the lowering, one
//! `emit_*` call per step, and stays hardware-neutral by never spelling any
//! of them; the machine turns each directive into instructions this silicon
//! runs.
//!
//! Emission and execution are named apart. A running guest's state (its memory,
//! its registers, entering a body and reaching the host) is
//! [`crate::environment::Environment`], and this trait is that trait plus
//! emission: `Machine: Environment`, in that direction. A backend that
//! interprets takes the supertrait and is *unable* to emit rather than merely
//! choosing not to, and a machine is written once rather than twice.
//!
//! `capabilities` is declared on the supertrait alone and inherited here.
//! Declaring it on both would leave every call site with two candidates and
//! no rule for choosing.
//!
//! This trait names no allocator: a machine can be hardware, and hardware has
//! no heap. Every answer is written into a caller's slice and its length
//! returned.

use ::alloc::{boxed::Box, vec};

use crate::{
    Result, capability::Capabilities, environment::Environment,
    placement::Placed, portable::site::Site,
};
use ::polyasm_format::fault::Refusal;
use ::polyasm_format::ir::{Program, Site as IrSite};
use ::polyasm_format::operands::OpCode;
use ::polyasm_format::register::RegisterSet;

/// What a machine writes where a guard closed a site.
///
/// One argument and not two numbers. The reason and the counter were both
/// `u32`, so a call that handed them over in the other order type-checked and
/// wrote a trap naming the wrong reason at the wrong place; named fields
/// cannot be swapped that way.
///
/// The reason is a closed name because the code a guest reads was invented at
/// each site: this tree passed `0`, `1`, `3`, `7` and `9` from different
/// places and nothing said what any of them meant.
///
/// It is [`Refusal`] and not [`::polyasm_format::fault::Fault`]. `Fault` says
/// what a **row** refuses on, and a guard closing a site is refusing where no
/// row is. A machine that holds a row's fault instead crosses by
/// [`::polyasm_format::fault::Fault::refusal`], so no machine picks a number.
///
/// The place is a [`Site`] and not a bare counter. A `u32` here is an open
/// type: every number of that width is one of its values, so the body the
/// counter belongs to travelled beside it or not at all, and a machine that
/// wanted to name both had a number and a guess. [`Site`] carries the body and
/// the instruction together and is what [`crate::plugin::Guard::refuse`]
/// already speaks, so the value a guard decided on is the value the machine
/// is handed, unchanged and never rebuilt from halves.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Trapped {
    /// Why the guest is stopped, as the guest is shown it.
    pub refusal: Refusal,

    /// The place in the guest program the closed site sits at.
    pub site: Site,
}

/// What a machine writes where a call leaves it.
///
/// One argument and not two. The record and the placement are unrelated
/// numbers that travelled side by side, and a machine reading them apart had
/// nothing holding the pair together: a forwarding implementation that handed
/// them on in the other order still type-checked wherever the placement was
/// built inline, and the crates that answer this trait each wrote that
/// forwarding once. Named fields cannot be handed on in the other order.
///
/// The record is the body being entered, in the numbering
/// [`Emitter::open`] speaks.
///
/// The placement is a [`Placed`] and never a machine index, for the reason
/// [`Emitter::emit_call_foreign`] states: "nowhere, stepped by the runtime" is
/// one of its answers, and no reserved index says that.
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

/// One cell of a record's own frame that a host register may stand for.
///
/// A frame cell is the one piece of a guest's linear memory whose every
/// reader and writer a walk can name: the frame is opened by the record that
/// owns it, and an address formed from the stack pointer and a constant is
/// the only way into it. Where nothing derived from that pointer leaves the
/// record, no access outside the ones named here can reach the cell, and a
/// host register standing for it is read and written where memory would have
/// been.
///
/// The addresses are carried as the registers that form them and never as a
/// number, because the machine has no way to compute a guest address while it
/// emits: it sees a base register and a displacement, and what it needs is to
/// recognise the pair. `bases` is a bit set over the integer file with bit `n`
/// naming guest register `n`, and every access to the cell carries one of them
/// and this displacement.
///
/// The pair is a cross-check and not the whole answer. A register that
/// addresses the cell at one step of a record addresses something else at
/// another, because a guest re-forms the address of its own local wherever it
/// reads one and the register it lands in is whichever one is free. Which
/// points
/// reach the cell is what [`Emitter::at_cell`] carries, one point at a time,
/// and this pair is what a machine asks beside it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Promoted {
    /// The guest registers that address the cell.
    ///
    /// A [`RegisterSet`] and no longer a bare word. It travelled as a `u32`
    /// with "bit `n` names guest register `n`" written in prose beside it, and
    /// prose is not a type: the same `u32` holds this set, the preserved bank
    /// below, a displacement, a byte count and a frame width, and every one of
    /// those type-checks where a set of registers is wanted.
    pub bases: RegisterSet,
    /// The displacement every access to the cell carries.
    pub displacement: i64,
    /// How far above the record's own stack pointer the cell begins.
    pub offset: i64,
    /// How many bytes of the cell the record reads and writes.
    pub bytes: u8,
    /// How wide the frame the cell sits in is.
    ///
    /// Carried beside the offset because the offset alone does not say where
    /// the cell sits relative to the frame *pointer*, and everything a
    /// machine writes into a frame of its own accord it writes from that end.
    /// A machine that saves nothing there has no use for it; one that does
    /// needs both numbers to tell its own storage from the guest's.
    pub frame: u32,
    /// The callee-saved bank the frame the cell sits in preserves.
    ///
    /// The same set [`Emitter::emit_frame_open`] is handed, named as one. A
    /// walk cannot say where those registers land, because where a machine
    /// puts them is the machine's own layout, so the set travels down and the
    /// machine answers whether the cell clears it.
    ///
    /// It stood beside [`Promoted::frame`] as a second `u32`, and the two are
    /// a set of registers and a byte width. A call that filled one from the
    /// other compiled at every site that builds this record; named, neither
    /// can be written where the other belongs.
    pub saved: RegisterSet,
}

/// One step, and the room the instructions it becomes are selected into.
///
/// Two slots that a positional list could not keep apart by type alone once
/// either end changed: named fields state which is read and which is written.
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
/// [`Machine`], so a method that never mentions it gives inference nothing to
/// solve from, and a machine implementing `Machine<P>` for every `P` (which
/// every machine here does) leaves `machine.open(0)` ambiguous with no way for
/// a caller to say which `P` it means. Naming the two that read a program
/// apart from the rest is the type stating what holds of the rest.
///
/// [`Self::REGISTERS`] is an associated constant, because the width is a fact
/// the machine answers and a caller never supplies. That costs object-safety,
/// which costs nothing here: `dyn` is a means of storage in this crate and
/// never one of passing, and a set of unlike machines is a tuple whose members
/// are each monomorphised.
///
/// **One registry row is one method, and no method takes an opcode tag.** A
/// tag turns a family into a single question a machine claims or declines
/// whole, so a target spelling three rows of four could answer neither three
/// nor four; a method per row lets each machine answer each row, and lets the
/// compiler name the machine that answers none. `Fadd32` and `Xadd32` are two
/// methods, and which register file each writes is the row's own answer,
/// carried in the method it wrote.
///
/// The methods named after registry rows are written explicitly beside the
/// exhaustive dispatcher, so every method and every dispatch arm can be
/// inspected without expanding generated code. The rest are the directives a
/// backend gives that no row spells: opening a record, marking a landing, and
/// the permissions a walk hands down.
///
/// Method names are the registry's own spelling, prefixed with `emit_`,
/// so `emit_Xadd32` is the row `Xadd32`, and reading it that way round is the
/// one way to read it.
///
/// No method allocates. A machine can be hardware and hardware has no heap, so
/// every answer is written into a caller's slice and its length returned.
#[allow(non_snake_case, unused_attributes)]
pub trait Emitter: Environment {
    /// How many registers this machine's file has.
    ///
    /// An associated constant and not a parameter of the trait, because the
    /// width is the machine's own property: a caller that could pass a number
    /// could pass the wrong one and nothing would check it. It is the single
    /// statement of the length [`Environment::registers`] answers, and it comes
    /// from the spec, `polyasm_format`'s register set width, or the count the
    /// silicon actually has, eleven for eBPF.
    const REGISTERS: usize;

    /// One instruction of this machine's own instruction set.
    ///
    /// The machine answers what it emits into, so nothing above it owns a
    /// second spelling of any target's encoding. `Copy` because a selection
    /// writes into a caller's slice and reads back out of it, and `Default`
    /// because that slice has to exist before anything is selected into it:
    /// the caller lends [`Self::upper_bound`] of them, and a type with no
    /// empty value could not be lent.
    type Emit: Copy + Default;

    /// Selects the instructions one step becomes, and answers how many.
    ///
    /// `&self`, because selection is a function of the step and the target and
    /// not of anything the machine accumulated. What a branch reaches is not
    /// known here (an emit carries the step index it names and [`Self::finish`]
    /// resolves it once every emit's length is known), which is what lets this
    /// stay a pure selection.
    ///
    /// No default stands here. A default refusal compiles for a machine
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
    /// of them before entry, one on entry, or none at all if it steps them
    /// instead), and never how they are spelled.
    fn open(&mut self, record: u32) -> Result<()>;

    /// Closes the record being emitted and answers its length in bytes.
    fn close(&mut self) -> Result<usize>;

    /// Marks the step something transfers to.
    ///
    /// Directed immediately before any step named by a jump or a branch.
    /// Without it a machine holding guest registers in host registers cannot
    /// know where to write them back, so it either spills at every step or is
    /// wrong.
    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()>;

    /// Names the guest registers a later step may still read.
    ///
    /// A machine that holds guest registers in host ones writes them back
    /// wherever control can leave, and a register nothing reads again is
    /// written back for no reader. This carries the set that a reader exists
    /// for, as a bit set over the integer file with bit `n` naming guest
    /// register `n`, so the write-back can drop the rest.
    ///
    /// The default accepts it and does nothing, because the set is an
    /// permission to write less and never an instruction to write differently:
    /// a machine that writes every held register back is correct whatever this
    /// says, so a machine with no register cache owes this nothing.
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
    /// this set narrows. The leaving set cannot narrow it: a step's own
    /// operands are read after the write-back and are not in it, so an
    /// eviction that consulted it would drop a value the step is about to
    /// read and reload it out of a file the drop left behind.
    ///
    /// The default accepts it and does nothing, for the reason
    /// [`Self::live`]'s does: writing every evicted register back is correct
    /// whatever this says, so this is a permission to write less and never an
    /// instruction to write differently. A walk that answers nothing leaves
    /// the set at every bit, which is what a machine reads before the first
    /// call.
    #[inline]
    fn reaching(&mut self, _registers: u32) {}

    /// Names the guest registers a machine may hold in host ones for the whole
    /// of this record.
    ///
    /// Directed once, immediately after [`Self::promote`] and before any step
    /// or landing of the record is directed, because what it says holds of the
    /// record and not of the point it is said at. That is the whole of its
    /// soundness: a placement that never varies is one every edge into every
    /// landing agrees about without anything having to compute the agreement,
    /// so a landing owes the file nothing.
    ///
    /// What the machine still owes is the file itself, wherever somebody else
    /// reads it: a call, a computed call, a host operation, a return and a
    /// trap. A machine that takes this has to write a held register back at
    /// each of those and read it again after the ones it comes back from.
    ///
    /// It answers `Result` where [`Self::live`] and [`Self::promote`] do not,
    /// because taking a register is emission: the value has to be read out of
    /// the file where the record begins, and a machine with nowhere to put it
    /// says so.
    ///
    /// The default takes nothing and emits nothing. A machine that holds a
    /// guest register only within a step run is correct whatever this says,
    /// so this is a permission and never an instruction, and a walk that
    /// answers an empty set gives the permission to nothing.
    #[inline]
    fn resident(&mut self, _registers: u32) -> Result<()> {
        Ok(())
    }

    /// Names the one cell of this record's own frame a host register may
    /// stand for, for as long as the record lasts.
    ///
    /// Directed once, immediately after [`Self::open`] and before any step of
    /// the record is directed, because what it says holds of the whole body
    /// and not of the point it is said at.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that reads and writes the cell wherever the record
    /// names it is correct whatever this says, so this is a permission and
    /// never an instruction. A walk that answers [`None`] gives that
    /// permission to nothing, which is what a machine reads before the first
    /// call.
    #[inline]
    fn promote(&mut self, _cell: Option<Promoted>) {}

    /// Names the step directed next as one that reaches the promoted cell.
    ///
    /// Directed before every step of the record, the way [`Self::live`] is,
    /// because a base register is not the question. A guest re-forms the
    /// address of its own local wherever it reads one, and the register it
    /// lands in is whichever one is free, so the same register addresses the
    /// cell at one step of a record and something else at another. The walk
    /// answers which *points* reach the cell, and this carries that answer
    /// one point at a time.
    ///
    /// This and [`Self::off_cell`] are two directives and not one carrying a
    /// flag. A machine handed `reaches: bool` splits its own body on it, which
    /// is the walk's branch taken apart inside the machine rather than
    /// answered by which directive arrived; the walk already knows which of
    /// the two it is naming, and saying so is the whole of what it has to say.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that reads and writes the cell in the guest's memory
    /// wherever the record names it is correct whatever this says.
    #[inline]
    fn at_cell(&mut self) {}

    /// Names the step directed next as one that does not reach the promoted
    /// cell.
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
    /// the record opens. A machine whose bank costs the record nothing may
    /// ignore it; a machine whose widest slots are bought with a save at the
    /// opening and a restore at every exit reads it to buy none for a record
    /// that could not fill them.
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
    /// The other of the pair [`Self::joined`] opens. Such a landing has no
    /// disagreement between edges to settle, so a machine may carry whatever
    /// arrangement it already held across it.
    #[inline]
    fn entered_once(&mut self) {}

    /// Names the guest registers every edge into the landing directed next
    /// agrees are counted narrow.
    ///
    /// Directed before [`Self::emit_label`] and read by it, beside
    /// [`Self::joined`], because a landing is the only point where a machine
    /// stops knowing what it counted. A machine that keeps a set of registers
    /// whose upper half it finds zero has to empty that set
    /// wherever control can arrive from elsewhere, since an edge it did not
    /// walk carries its own values. This names the part of the set no edge
    /// disagrees about, so the emptying takes what the edges disagree on and
    /// leaves the rest.
    ///
    /// Being *agreed* is the whole of the soundness, and it is a property of
    /// the value and not of where the value sits. A register whose upper half
    /// is zero is written back to the file with a zero upper half and read out
    /// of it the same way, so a set the edges agree on survives the write-back
    /// the landing makes and the placement each edge happened to leave.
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
    /// because what it separates is one step from the one beside it and not
    /// one record from another. A machine reads it where it holds two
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

    /// Names the guest program counter of the step directed next.
    ///
    /// Directed before every step of the record, the way [`Self::at_cell`] is,
    /// and before the landing that step carries, because the landing is part
    /// of the same step and a machine that refuses one of the two refuses at
    /// the same place.
    ///
    /// What it is for is the refusal. A machine refuses out of the middle of
    /// an `emit`, and the value it hands back names a category and nothing
    /// else: the words are stated on a stream and the site is lost by the time
    /// a caller reads the failure. A caller told which step this directs last
    /// holds the site the refusal belongs to without the machine
    /// having to carry one, because the step directed last is the step
    /// refused.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that keeps no site is correct whatever this says,
    /// and its caller reports a refusal that names no step, which is what
    /// every caller had before.
    #[inline]
    fn at_pc(&mut self, _pc: u32) {}

    /// Directs a call of a record that is placed on another machine.
    ///
    /// One image is spread over the devices that are present, so a body this
    /// machine holds may call one it does not. Nothing about that call is this
    /// machine's to perform (it cannot enter a kernel program or a synthesised
    /// design), so what it emits is a handshake with whatever owns both
    /// machines, carrying the record and where the placement put it.
    ///
    /// The placement crosses as a [`Placed`], and never as a machine index,
    /// because "nowhere, stepped by the runtime" is one of its answers and a
    /// reserved index is not a way to say it: a machine that forgot to
    /// compare would emit a handshake naming a machine that does not exist.
    /// A machine whose seam is a number spells the interpreted case itself,
    /// at the point where it writes bytes.
    ///
    /// The registers are not marshalled and must not be: PolyASM passes its
    /// arguments and its answer in the register file, and the file is shared
    /// state the runtime can read on both sides. Only the two numbers cross.
    ///
    /// No default stands here, for the reason no row's method has one: a
    /// machine that has never been placed beside another still has to say so
    /// itself, and a default would say it on behalf of a machine nobody asked.
    ///
    /// The two numbers cross as one [`Called`] and never as two arguments, for
    /// the reason [`Trapped`] is one argument.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()>;

    /// Directs the refusal one guard decided on.
    ///
    /// A [`crate::plugin::Guard`] decides whether a site needs one; this
    /// is what the site becomes when it does. Apart from the `Trap` row's own
    /// method, because a guard's refusal is a site the backend decided to
    /// close and never an instruction the program spelled.
    ///
    /// **What this emits does not return to the caller of the record it sits
    /// in.** A refusal stops the guest; it is not an answer a record hands
    /// back. The distinction is the whole of this method: a machine that
    /// writes the reason into the place a record's answer is read from, and
    /// then leaves the record the way a record that answered leaves it, has
    /// emitted a *value* and not a refusal, and the caller reads it as the
    /// answer it asked for. [`Refusal`] names why the guest stopped and no
    /// caller inside the guest is a reader of it.
    ///
    /// It cost the regex lane. `polytime-frontend-llvm` stubs a record it
    /// cannot spell with the `Trap` row, `aho_corasick`'s four
    /// `SlimPolyasm::<1..4>::new` were four of those stubs, and the host
    /// machine wrote each stub as the two instructions that load a reason and
    /// leave. The call site read no reason — it steps straight past the call
    /// — so the `Option<Searcher>` those records answer was never written,
    /// the `Arc` inside it was read as a null guest pointer, and the atomic
    /// that clones it faulted on guest address zero, eight frames away from
    /// the record that refused. A stub that stops where it stands names
    /// itself; a stub that returns is a wrong answer wearing the shape of a
    /// right one.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()>;

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()>;

    /// The row whose whole meaning is to stop.
    ///
    /// [`::polyasm_format::fault::fault`] answers
    /// [`::polyasm_format::fault::Fault::Always`] for it and
    /// [`::polyasm_format::fault::Fault::refusal`] crosses that to
    /// [`Refusal::Trap`], so the reason the guest is shown is read and never
    /// chosen. `Refusal::Unsupported` is a different reason and belongs to a
    /// site a machine could not spell, which this row is not: this row is a
    /// site the program spelled.
    ///
    /// **What this emits does not return to the caller of the record it sits
    /// in**, for the reason [`Emitter::emit_trap`] states at length. The two
    /// methods are one sentence said at the two places a refusal is decided:
    /// there by a guard, here by the program.
    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()>;

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()>;

    /// Directs whichever row this instruction is.
    ///
    /// The one call a backend outside an implementation makes. It holds a row
    /// as a value, hands the value over, and never names a row's own method —
    /// so it never has a place to write a branch. The branching happens once
    /// in this default body, and the match is exhaustive.
    ///
    /// # A default, and no machine may write its own
    ///
    /// Every method above is required on purpose: a machine that has not
    /// answered a row must be named by the compiler. This one is the opposite
    /// and for the same reason — it is not an answer, it is the distribution,
    /// and there is nothing about it for a machine to decide. An
    /// implementation that wrote its own would be a second statement of which
    /// row reaches which method, in a place nothing holds to the first.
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
        }
    }
}

/// One machine, asked about one program.
///
/// Everything a machine can answer without being handed a program is
/// [`Emitter`], and this is the rest: the two methods that walk a record.
/// The split is not a tidying. `P` is a parameter of the trait, so a method
/// that does not mention it cannot have it inferred from its own call, and a
/// machine carrying a blanket implementation over every `P` leaves every one of
/// the directives below ambiguous at method syntax. Naming the two that read a
/// program apart from the directives that leave one alone is the type saying
/// what holds.
pub trait Machine<P: Program + ?Sized = ()>: Emitter {
    /// Selects the instructions one whole record becomes.
    ///
    /// The default calls [`Self::select`] over the record's steps in turn.
    /// **Sequentiality is a property of this default and not a requirement of
    /// the trait**, which is what leaves room for a machine that takes a
    /// kernel whole: a GPU or a DPU overrides this and never sees a step on
    /// its own.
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
                    refused!(
                        InvalidData,
                        "record {record} names {steps} steps and has no \
                         step {index}"
                    )
                })?;
            let rest = into.get_mut(written..).ok_or_else(|| {
                refused!(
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

    /// Answers the most emits one record can produce.
    ///
    /// The caller lends exactly this many, so the machine says how much room
    /// its own selection needs rather than the caller guessing. It is an upper
    /// bound and not a count: a selection that comes in under it is ordinary,
    /// and one that would go over it is a machine that answered wrongly.
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize;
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
/// borrows, a machine that overrode `emit_call_foreign` would silently refuse
/// through the borrow.
impl<T: Emitter + ?Sized> Emitter for &mut T {
    /// The borrowed machine's own instruction, so a borrow selects into
    /// exactly what the value it borrows selects into.
    type Emit = T::Emit;

    /// The borrowed machine's own width, so a borrow and the value
    /// it borrows answer the same file length.
    const REGISTERS: usize = T::REGISTERS;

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
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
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
    fn resident(&mut self, registers: u32) -> Result<()> {
        (**self).resident(registers)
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
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value held. No default stands on this method, so the
    /// held implementation always defines one and there is nothing this could
    /// accidentally inherit.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        (**self).emit_call_foreign(called)
    }

    /// Forwards to the value held. The trait requires this method, so the
    /// held implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        (**self).emit_trap(trapped)
    }
}

/// A borrow walks the program the borrowed machine walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for &mut T {
    /// Forwarded rather than inherited, so a borrow of a machine that takes a
    /// kernel whole does not fall back to the sequential default.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        (**self).region(regioning)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        (**self).upper_bound(bounding)
    }
}

/// An owned box is the machine it holds.
///
/// The other half of keeping `dyn` to storage. A machine chosen at run time is
/// held in a box, and this is what lets one be passed on afterwards without
/// unwrapping it at every boundary. `dyn Machine` is not among the things a box
/// may hold ([`Machine::REGISTERS`] is an associated constant), and a
/// heterogeneous set is a tuple of monomorphised members instead.
///
/// Forwarding is total for the same reason as the borrow above.
impl<T: Emitter + ?Sized> Emitter for Box<T> {
    /// The held machine's own instruction, so a box selects into exactly what
    /// the value it holds selects into.
    type Emit = T::Emit;

    /// The held machine's own width, so a box and the value it holds
    /// answer the same file length.
    const REGISTERS: usize = T::REGISTERS;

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
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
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
    fn resident(&mut self, registers: u32) -> Result<()> {
        (**self).resident(registers)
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
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value held. No default stands on this method, so the
    /// held implementation always defines one and there is nothing this could
    /// accidentally inherit.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        (**self).emit_call_foreign(called)
    }

    /// Forwards to the value held. The trait requires this method, so the
    /// held implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        (**self).emit_trap(trapped)
    }
}

/// A box walks the program the machine it holds walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for Box<T> {
    /// Forwarded rather than inherited, so a box holding a machine that takes
    /// a kernel whole does not fall back to the sequential default.
    #[inline]
    fn region(&self, regioning: Regioning<'_, P, Self::Emit>) -> Result<usize> {
        (**self).region(regioning)
    }

    /// Forwards to the value held.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        (**self).upper_bound(bounding)
    }
}

/// A set of unlike machines, held as a tuple.
///
/// A backend drives several machines at once, and the slice that would say so
/// (`&mut [&mut dyn Machine]`) cannot be written: [`Machine::REGISTERS`] and
/// [`Machine::Emit`] are associated items, so no machine is object-safe. A
/// tuple says it instead, and says it better: every member is monomorphised,
/// which machines a compilation holds is written in its type, and a combination
/// that does not fit is a compile error, well before run time.
///
/// The members meet at bytes because [`Machine::Emit`] differs from one to
/// the next. Each member selects with its own emit type and writes its own
/// bytes through [`Machine::finish`], and what crosses this trait's surface is
/// what every target has in common.
pub trait Machines<P: Program + ?Sized> {
    /// How many machines this set holds.
    ///
    /// A `u16` because it indexes [`crate::placement::Placed::Machine`], and an
    /// associated constant because the count is the tuple's own shape, a caller
    /// cannot pass a different one and nothing would check it.
    const COUNT: u16;

    /// Answers what the machine at one index says of itself, and nothing for
    /// an index this set does not hold.
    ///
    /// A placement is handed these in index order, so the answer at `index` is
    /// what [`crate::placement::Placed::Machine`] carrying that index means.
    ///
    /// An [`Option`], because a set of two machines has no third and *no
    /// machine* is not the same statement as *a machine that spells nothing*.
    /// The empty capability set is an answer a member may genuinely give — a
    /// machine that claims no extension says exactly that — so a set answering
    /// it for an absent index made the two indistinguishable, and a caller
    /// walking one index past the end read a member that was never there as a
    /// member that could do nothing.
    fn capabilities(&self, index: u16) -> Option<Capabilities>;

    /// Writes one record's bytes for the machine at one index.
    ///
    /// The whole of what a set does. The member is asked how much room its
    /// selection needs, is lent exactly that, selects the record into it, and
    /// writes the bytes; the emit type never leaves the member, which is what
    /// lets unlike machines stand in one collection at all.
    fn region(&self, directed: Directed<'_, P>) -> Result<usize>;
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

    /// Refuses, because an empty set has no member to direct a record into.
    ///
    /// A refusal and not a zero: a caller that reached here is told by a
    /// placement to put a record somewhere, and there is nowhere.
    #[inline]
    fn region(&self, directed: Directed<'_, P>) -> Result<usize> {
        let Directed {
            into: _into,
            index,
            program: _program,
            record: _record,
        } = directed;
        refuse!(
            InvalidInput,
            "a record is directed at machine {index} of a set that holds none"
        )
    }
}

/// Writes one record's bytes through one machine, lending it what it asked
/// for.
///
/// The one place the lending contract is spelled: the machine answers
/// [`Machine::upper_bound`], is lent exactly that many emits, selects into
/// them and writes the bytes. Every member of every tuple below goes through
/// here, so a set cannot lend one member differently from another.
struct WrittenThrough<'a, P: ?Sized, M: ?Sized> {
    /// The bytes the record is written into.
    into: &'a mut [u8],
    /// The machine that selects and writes.
    machine: &'a M,
    /// The program the record belongs to.
    program: &'a P,
    /// Which record of it is written.
    record: u32,
}

fn written_through<P, M>(written: WrittenThrough<'_, P, M>) -> Result<usize>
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
        refused!(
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
macro_rules! machines {
    ($count:expr; $(($index:tt, $member:ident)),+) => {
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
                    _ => refuse!(
                        InvalidInput,
                        "a record is directed at machine {index} of a set \
                         that holds {}",
                        <Self as Machines<P>>::COUNT
                    ),
                }
            }
        }
    };
}

machines!(1; (0, M0));

machines!(2; (0, M0), (1, M1));

machines!(3; (0, M0), (1, M1), (2, M2));

machines!(4; (0, M0), (1, M1), (2, M2), (3, M3));

#[cfg(test)]
mod tests {
    use ::alloc::{boxed::Box, format, string::String, vec::Vec};

    use ::polyasm_format::{
        bank::IntegerFile,
        executable::Opcode,
        operands::{OpCode, carried},
        register::{Banked, Register},
    };
    use ::wasm_direct_core::error::bail;

    use super::{Called, Emitter, Finishing, Labeled, Selecting, Trapped};
    use crate::{
        Result,
        capability::Capabilities,
        environment::{Calling, Environment},
    };

    /// What one row's method was reached with.
    ///
    /// Both halves, because the entry can fail in two ways that a count of
    /// calls reads alike: it can reach the wrong row's method, and it can
    /// reach the right one having lost the operands on the way.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Reached {
        /// The operands the method was handed, spelled by the field names the
        /// row declares, which is what the derived formatting writes.
        operands: String,

        /// The row whose own method ran.
        row: Opcode,
    }

    /// Answers whether each instruction walked was answered by its own row's
    /// method, in the order the instructions were walked.
    ///
    /// The whole of what the entry claims, written once so a machine that
    /// holds it and a machine that breaks it are read by the same sentence.
    /// A judge that only counted calls would pass every machine below.
    /// One walk's record of what ran, beside the rows that were walked.
    ///
    /// The two stood as neighbouring slices whose element types differ only
    /// because [`Reached`] carries the operands with the row. A judge handed
    /// them the other way round compares a row against itself and passes a
    /// machine that answered none of them.
    struct Answered<'a> {
        /// What each method call recorded, in the order the calls came.
        reached: &'a [Reached],
        /// The rows the walk handed over, in the order it handed them.
        rows: &'a [Opcode],
    }

    fn answered(answered: Answered<'_>) -> bool {
        let Answered { reached, rows } = answered;
        reached.len() == rows.len()
            && reached.iter().zip(rows).all(|(one, row)| one.row == *row)
    }

    /// The machine whose every body spells its own row.
    #[derive(Default)]
    struct Naming {
        /// What each method that ran was reached with.
        reached: Vec<Reached>,
    }

    /// The machine whose every body answers as one row.
    #[derive(Default)]
    struct Forgetting {
        /// What each method that ran was reached with.
        reached: Vec<Reached>,
    }

    /// The machine whose every body refuses.
    #[derive(Default)]
    struct Refusing {
        /// Never written, because no body of this machine answers.
        reached: Vec<Reached>,
    }

    impl Environment for Naming {
        #[inline]
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        #[inline]
        fn linear(&mut self) -> &mut [u8] {
            &mut []
        }

        #[inline]
        fn registers(&mut self) -> &mut [u64] {
            &mut []
        }

        #[inline]
        fn enter(&mut self, _record: u32) -> Result<u32> {
            Ok(0)
        }

        #[inline]
        fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
            Ok(0)
        }
    }

    impl Environment for Forgetting {
        #[inline]
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        #[inline]
        fn linear(&mut self) -> &mut [u8] {
            &mut []
        }

        #[inline]
        fn registers(&mut self) -> &mut [u64] {
            &mut []
        }

        #[inline]
        fn enter(&mut self, _record: u32) -> Result<u32> {
            Ok(0)
        }

        #[inline]
        fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
            Ok(0)
        }
    }

    impl Environment for Refusing {
        #[inline]
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        #[inline]
        fn linear(&mut self) -> &mut [u8] {
            &mut []
        }

        #[inline]
        fn registers(&mut self) -> &mut [u64] {
            &mut []
        }

        #[inline]
        fn enter(&mut self, _record: u32) -> Result<u32> {
            Ok(0)
        }

        #[inline]
        fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
            Ok(0)
        }
    }

    impl Emitter for Naming {
        type Emit = ();

        const REGISTERS: usize = 0;

        #[inline]
        fn emit_Nop(&mut self, operands: &carried::Nop<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ret(&mut self, operands: &carried::Ret<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Ret,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call(&mut self, operands: &carried::Call<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Call,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call1(&mut self, operands: &carried::Call1<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Call1,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call2(&mut self, operands: &carried::Call2<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Call2,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call3(&mut self, operands: &carried::Call3<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Call3,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call4(&mut self, operands: &carried::Call4<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Call4,
            });
            Ok(())
        }

        #[inline]
        fn emit_CallIndirect(
            &mut self,
            operands: &carried::CallIndirect<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::CallIndirect,
            });
            Ok(())
        }

        #[inline]
        fn emit_Jump(&mut self, operands: &carried::Jump<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Jump,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIf(&mut self, operands: &carried::BrIf<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIf,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfNot(
            &mut self,
            operands: &carried::BrIfNot<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfNot,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32(
            &mut self,
            operands: &carried::BrIfXeq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32(
            &mut self,
            operands: &carried::BrIfXneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32(
            &mut self,
            operands: &carried::BrIfXslt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32(
            &mut self,
            operands: &carried::BrIfXslteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32(
            &mut self,
            operands: &carried::BrIfXult32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32(
            &mut self,
            operands: &carried::BrIfXulteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64(
            &mut self,
            operands: &carried::BrIfXeq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64(
            &mut self,
            operands: &carried::BrIfXneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64(
            &mut self,
            operands: &carried::BrIfXslt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64(
            &mut self,
            operands: &carried::BrIfXslteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64(
            &mut self,
            operands: &carried::BrIfXult64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64(
            &mut self,
            operands: &carried::BrIfXulteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32I8(
            &mut self,
            operands: &carried::BrIfXeq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32I32(
            &mut self,
            operands: &carried::BrIfXeq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32I8(
            &mut self,
            operands: &carried::BrIfXneq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32I32(
            &mut self,
            operands: &carried::BrIfXneq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32I8(
            &mut self,
            operands: &carried::BrIfXslt32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32I32(
            &mut self,
            operands: &carried::BrIfXslt32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt32I8(
            &mut self,
            operands: &carried::BrIfXsgt32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgt32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt32I32(
            &mut self,
            operands: &carried::BrIfXsgt32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgt32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32I8(
            &mut self,
            operands: &carried::BrIfXslteq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32I32(
            &mut self,
            operands: &carried::BrIfXslteq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq32I8(
            &mut self,
            operands: &carried::BrIfXsgteq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgteq32I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq32I32(
            &mut self,
            operands: &carried::BrIfXsgteq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgteq32I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32U8(
            &mut self,
            operands: &carried::BrIfXult32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32U32(
            &mut self,
            operands: &carried::BrIfXult32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32U8(
            &mut self,
            operands: &carried::BrIfXulteq32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32U32(
            &mut self,
            operands: &carried::BrIfXulteq32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt32U8(
            &mut self,
            operands: &carried::BrIfXugt32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugt32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt32U32(
            &mut self,
            operands: &carried::BrIfXugt32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugt32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq32U8(
            &mut self,
            operands: &carried::BrIfXugteq32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugteq32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq32U32(
            &mut self,
            operands: &carried::BrIfXugteq32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugteq32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64I8(
            &mut self,
            operands: &carried::BrIfXeq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64I32(
            &mut self,
            operands: &carried::BrIfXeq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXeq64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64I8(
            &mut self,
            operands: &carried::BrIfXneq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64I32(
            &mut self,
            operands: &carried::BrIfXneq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXneq64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64I8(
            &mut self,
            operands: &carried::BrIfXslt64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64I32(
            &mut self,
            operands: &carried::BrIfXslt64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslt64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt64I8(
            &mut self,
            operands: &carried::BrIfXsgt64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgt64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt64I32(
            &mut self,
            operands: &carried::BrIfXsgt64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgt64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64I8(
            &mut self,
            operands: &carried::BrIfXslteq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64I32(
            &mut self,
            operands: &carried::BrIfXslteq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXslteq64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq64I8(
            &mut self,
            operands: &carried::BrIfXsgteq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgteq64I8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq64I32(
            &mut self,
            operands: &carried::BrIfXsgteq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXsgteq64I32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64U8(
            &mut self,
            operands: &carried::BrIfXult64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64U32(
            &mut self,
            operands: &carried::BrIfXult64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXult64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64U8(
            &mut self,
            operands: &carried::BrIfXulteq64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64U32(
            &mut self,
            operands: &carried::BrIfXulteq64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXulteq64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt64U8(
            &mut self,
            operands: &carried::BrIfXugt64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugt64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt64U32(
            &mut self,
            operands: &carried::BrIfXugt64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugt64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq64U8(
            &mut self,
            operands: &carried::BrIfXugteq64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugteq64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq64U32(
            &mut self,
            operands: &carried::BrIfXugteq64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrIfXugteq64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrTable32(
            &mut self,
            operands: &carried::BrTable32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BrTable32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmov(&mut self, operands: &carried::Xmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmov,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xzero(&mut self, operands: &carried::Xzero<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xzero,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xone(&mut self, operands: &carried::Xone<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xone,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst8(
            &mut self,
            operands: &carried::Xconst8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xconst8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst16(
            &mut self,
            operands: &carried::Xconst16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xconst16,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst32(
            &mut self,
            operands: &carried::Xconst32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xconst32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst64(
            &mut self,
            operands: &carried::Xconst64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xconst64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32(
            &mut self,
            operands: &carried::Xadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32U8(
            &mut self,
            operands: &carried::Xadd32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32U32(
            &mut self,
            operands: &carried::Xadd32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64(
            &mut self,
            operands: &carried::Xadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64U8(
            &mut self,
            operands: &carried::Xadd64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64U32(
            &mut self,
            operands: &carried::Xadd64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmadd32(
            &mut self,
            operands: &carried::Xmadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmadd32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmadd64(
            &mut self,
            operands: &carried::Xmadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmadd64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32(
            &mut self,
            operands: &carried::Xsub32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32U8(
            &mut self,
            operands: &carried::Xsub32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub32U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32U32(
            &mut self,
            operands: &carried::Xsub32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub32U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64(
            &mut self,
            operands: &carried::Xsub64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64U8(
            &mut self,
            operands: &carried::Xsub64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub64U8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64U32(
            &mut self,
            operands: &carried::Xsub64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub64U32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMul32(
            &mut self,
            operands: &carried::XMul32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XMul32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul32S8(
            &mut self,
            operands: &carried::Xmul32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmul32S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul32S32(
            &mut self,
            operands: &carried::Xmul32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmul32S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMul64(
            &mut self,
            operands: &carried::XMul64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XMul64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul64S8(
            &mut self,
            operands: &carried::Xmul64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmul64S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul64S32(
            &mut self,
            operands: &carried::Xmul64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmul64S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xctz32(
            &mut self,
            operands: &carried::Xctz32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xctz32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xctz64(
            &mut self,
            operands: &carried::Xctz64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xctz64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xclz32(
            &mut self,
            operands: &carried::Xclz32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xclz32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xclz64(
            &mut self,
            operands: &carried::Xclz64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xclz64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpopcnt32(
            &mut self,
            operands: &carried::Xpopcnt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xpopcnt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpopcnt64(
            &mut self,
            operands: &carried::Xpopcnt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xpopcnt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotl32(
            &mut self,
            operands: &carried::Xrotl32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xrotl32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotl64(
            &mut self,
            operands: &carried::Xrotl64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xrotl64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotr32(
            &mut self,
            operands: &carried::Xrotr32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xrotr32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotr64(
            &mut self,
            operands: &carried::Xrotr64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xrotr64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl32(
            &mut self,
            operands: &carried::Xshl32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshl32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32S(
            &mut self,
            operands: &carried::Xshr32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32U(
            &mut self,
            operands: &carried::Xshr32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl64(
            &mut self,
            operands: &carried::Xshl64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshl64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64S(
            &mut self,
            operands: &carried::Xshr64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64U(
            &mut self,
            operands: &carried::Xshr64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl32U6(
            &mut self,
            operands: &carried::Xshl32U6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshl32U6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32SU6(
            &mut self,
            operands: &carried::Xshr32SU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr32SU6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32UU6(
            &mut self,
            operands: &carried::Xshr32UU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr32UU6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl64U6(
            &mut self,
            operands: &carried::Xshl64U6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshl64U6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64SU6(
            &mut self,
            operands: &carried::Xshr64SU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr64SU6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64UU6(
            &mut self,
            operands: &carried::Xshr64UU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xshr64UU6,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneg32(
            &mut self,
            operands: &carried::Xneg32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xneg32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneg64(
            &mut self,
            operands: &carried::Xneg64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xneg64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xeq64(&mut self, operands: &carried::Xeq64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xeq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneq64(
            &mut self,
            operands: &carried::Xneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xneq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslt64(
            &mut self,
            operands: &carried::Xslt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xslt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslteq64(
            &mut self,
            operands: &carried::Xslteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xslteq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xult64(
            &mut self,
            operands: &carried::Xult64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xult64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xulteq64(
            &mut self,
            operands: &carried::Xulteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xulteq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xeq32(&mut self, operands: &carried::Xeq32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xeq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneq32(
            &mut self,
            operands: &carried::Xneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xneq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslt32(
            &mut self,
            operands: &carried::Xslt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xslt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslteq32(
            &mut self,
            operands: &carried::Xslteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xslteq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xult32(
            &mut self,
            operands: &carried::Xult32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xult32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xulteq32(
            &mut self,
            operands: &carried::Xulteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xulteq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32O32(
            &mut self,
            operands: &carried::XLoad8U32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32O32(
            &mut self,
            operands: &carried::XLoad8S32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32O32(
            &mut self,
            operands: &carried::XLoad16LeU32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32O32(
            &mut self,
            operands: &carried::XLoad16LeS32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeO32(
            &mut self,
            operands: &carried::XLoad32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeO32(
            &mut self,
            operands: &carried::XLoad64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8O32(
            &mut self,
            operands: &carried::XStore8O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeO32(
            &mut self,
            operands: &carried::XStore16LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeO32(
            &mut self,
            operands: &carried::XStore32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeO32(
            &mut self,
            operands: &carried::XStore64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32Z(
            &mut self,
            operands: &carried::XLoad8U32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32Z(
            &mut self,
            operands: &carried::XLoad8S32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32Z(
            &mut self,
            operands: &carried::XLoad16LeU32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32Z(
            &mut self,
            operands: &carried::XLoad16LeS32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeZ(
            &mut self,
            operands: &carried::XLoad32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeZ(
            &mut self,
            operands: &carried::XLoad64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8Z(
            &mut self,
            operands: &carried::XStore8Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeZ(
            &mut self,
            operands: &carried::XStore16LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeZ(
            &mut self,
            operands: &carried::XStore32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeZ(
            &mut self,
            operands: &carried::XStore64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G32(
            &mut self,
            operands: &carried::XLoad8U32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G32(
            &mut self,
            operands: &carried::XLoad8S32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G32(
            &mut self,
            operands: &carried::XLoad16LeU32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G32(
            &mut self,
            operands: &carried::XLoad16LeS32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG32(
            &mut self,
            operands: &carried::XLoad32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG32(
            &mut self,
            operands: &carried::XLoad64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G32(
            &mut self,
            operands: &carried::XStore8G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG32(
            &mut self,
            operands: &carried::XStore16LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG32(
            &mut self,
            operands: &carried::XStore32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG32(
            &mut self,
            operands: &carried::XStore64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G32Bne(
            &mut self,
            operands: &carried::XLoad8U32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G32Bne(
            &mut self,
            operands: &carried::XLoad8S32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G32Bne(
            &mut self,
            operands: &carried::XLoad16LeU32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G32Bne(
            &mut self,
            operands: &carried::XLoad16LeS32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG32Bne(
            &mut self,
            operands: &carried::XLoad32LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeG32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG32Bne(
            &mut self,
            operands: &carried::XLoad64LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeG32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G32Bne(
            &mut self,
            operands: &carried::XStore8G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG32Bne(
            &mut self,
            operands: &carried::XStore16LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeG32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG32Bne(
            &mut self,
            operands: &carried::XStore32LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeG32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG32Bne(
            &mut self,
            operands: &carried::XStore64LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeG32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_PushFrame(
            &mut self,
            operands: &carried::PushFrame<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::PushFrame,
            });
            Ok(())
        }

        #[inline]
        fn emit_PopFrame(
            &mut self,
            operands: &carried::PopFrame<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::PopFrame,
            });
            Ok(())
        }

        #[inline]
        fn emit_PushFrameSave(
            &mut self,
            operands: &carried::PushFrameSave<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::PushFrameSave,
            });
            Ok(())
        }

        #[inline]
        fn emit_PopFrameRestore(
            &mut self,
            operands: &carried::PopFrameRestore<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::PopFrameRestore,
            });
            Ok(())
        }

        #[inline]
        fn emit_StackAlloc32(
            &mut self,
            operands: &carried::StackAlloc32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::StackAlloc32,
            });
            Ok(())
        }

        #[inline]
        fn emit_StackFree32(
            &mut self,
            operands: &carried::StackFree32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::StackFree32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext8(&mut self, operands: &carried::Zext8<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Zext8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext16(
            &mut self,
            operands: &carried::Zext16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Zext16,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext32(
            &mut self,
            operands: &carried::Zext32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Zext32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext8(&mut self, operands: &carried::Sext8<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Sext8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext16(
            &mut self,
            operands: &carried::Sext16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Sext16,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext32(
            &mut self,
            operands: &carried::Sext32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Sext32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XAbs32(
            &mut self,
            operands: &carried::XAbs32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XAbs32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XAbs64(
            &mut self,
            operands: &carried::XAbs64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XAbs64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv32S(
            &mut self,
            operands: &carried::XDiv32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XDiv32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv64S(
            &mut self,
            operands: &carried::XDiv64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XDiv64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv32U(
            &mut self,
            operands: &carried::XDiv32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XDiv32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv64U(
            &mut self,
            operands: &carried::XDiv64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XDiv64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem32S(
            &mut self,
            operands: &carried::XRem32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XRem32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem64S(
            &mut self,
            operands: &carried::XRem64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XRem64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem32U(
            &mut self,
            operands: &carried::XRem32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XRem32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem64U(
            &mut self,
            operands: &carried::XRem64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XRem64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBand32(
            &mut self,
            operands: &carried::XBand32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBand32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband32S8(
            &mut self,
            operands: &carried::Xband32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xband32S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband32S32(
            &mut self,
            operands: &carried::Xband32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xband32S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBand64(
            &mut self,
            operands: &carried::XBand64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBand64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband64S8(
            &mut self,
            operands: &carried::Xband64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xband64S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband64S32(
            &mut self,
            operands: &carried::Xband64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xband64S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBor32(
            &mut self,
            operands: &carried::XBor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBor32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor32S8(
            &mut self,
            operands: &carried::Xbor32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbor32S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor32S32(
            &mut self,
            operands: &carried::Xbor32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbor32S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBor64(
            &mut self,
            operands: &carried::XBor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBor64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor64S8(
            &mut self,
            operands: &carried::Xbor64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbor64S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor64S32(
            &mut self,
            operands: &carried::Xbor64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbor64S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBxor32(
            &mut self,
            operands: &carried::XBxor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBxor32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor32S8(
            &mut self,
            operands: &carried::Xbxor32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbxor32S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor32S32(
            &mut self,
            operands: &carried::Xbxor32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbxor32S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBxor64(
            &mut self,
            operands: &carried::XBxor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBxor64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor64S8(
            &mut self,
            operands: &carried::Xbxor64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbxor64S8,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor64S32(
            &mut self,
            operands: &carried::Xbxor64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbxor64S32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBnot32(
            &mut self,
            operands: &carried::XBnot32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBnot32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBnot64(
            &mut self,
            operands: &carried::XBnot64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XBnot64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin32U(
            &mut self,
            operands: &carried::Xmin32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmin32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin32S(
            &mut self,
            operands: &carried::Xmin32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmin32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax32U(
            &mut self,
            operands: &carried::Xmax32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmax32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax32S(
            &mut self,
            operands: &carried::Xmax32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmax32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin64U(
            &mut self,
            operands: &carried::Xmin64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmin64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin64S(
            &mut self,
            operands: &carried::Xmin64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmin64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax64U(
            &mut self,
            operands: &carried::Xmax64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmax64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax64S(
            &mut self,
            operands: &carried::Xmax64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xmax64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XSelect32(
            &mut self,
            operands: &carried::XSelect32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XSelect32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XSelect64(
            &mut self,
            operands: &carried::XSelect64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XSelect64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Trap(&mut self, operands: &carried::Trap<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Trap,
            });
            Ok(())
        }

        #[inline]
        fn emit_CallIndirectHost(
            &mut self,
            operands: &carried::CallIndirectHost<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::CallIndirectHost,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpcadd(
            &mut self,
            operands: &carried::Xpcadd<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xpcadd,
            });
            Ok(())
        }

        #[inline]
        fn emit_XmovFp(
            &mut self,
            operands: &carried::XmovFp<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XmovFp,
            });
            Ok(())
        }

        #[inline]
        fn emit_XmovLr(
            &mut self,
            operands: &carried::XmovLr<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XmovLr,
            });
            Ok(())
        }

        #[inline]
        fn emit_Bswap32(
            &mut self,
            operands: &carried::Bswap32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Bswap32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Bswap64(
            &mut self,
            operands: &carried::Bswap64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Bswap64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32UoverflowTrap(
            &mut self,
            operands: &carried::Xadd32UoverflowTrap<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd32UoverflowTrap,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64UoverflowTrap(
            &mut self,
            operands: &carried::Xadd64UoverflowTrap<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd64UoverflowTrap,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMulHi64S(
            &mut self,
            operands: &carried::XMulHi64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XMulHi64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMulHi64U(
            &mut self,
            operands: &carried::XMulHi64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XMulHi64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbmask32(
            &mut self,
            operands: &carried::Xbmask32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbmask32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbmask64(
            &mut self,
            operands: &carried::Xbmask64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xbmask64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16BeU32O32(
            &mut self,
            operands: &carried::XLoad16BeU32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16BeU32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16BeS32O32(
            &mut self,
            operands: &carried::XLoad16BeS32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16BeS32O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32BeO32(
            &mut self,
            operands: &carried::XLoad32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64BeO32(
            &mut self,
            operands: &carried::XLoad64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16BeO32(
            &mut self,
            operands: &carried::XStore16BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32BeO32(
            &mut self,
            operands: &carried::XStore32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64BeO32(
            &mut self,
            operands: &carried::XStore64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32BeO32(
            &mut self,
            operands: &carried::Fload32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload32BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64BeO32(
            &mut self,
            operands: &carried::Fload64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload64BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32BeO32(
            &mut self,
            operands: &carried::Fstore32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore32BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64BeO32(
            &mut self,
            operands: &carried::Fstore64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore64BeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeO32(
            &mut self,
            operands: &carried::Fload32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload32LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeO32(
            &mut self,
            operands: &carried::Fload64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload64LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeO32(
            &mut self,
            operands: &carried::Fstore32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore32LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeO32(
            &mut self,
            operands: &carried::Fstore64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore64LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeZ(
            &mut self,
            operands: &carried::Fload32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload32LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeZ(
            &mut self,
            operands: &carried::Fload64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload64LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeZ(
            &mut self,
            operands: &carried::Fstore32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore32LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeZ(
            &mut self,
            operands: &carried::Fstore64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore64LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeG32(
            &mut self,
            operands: &carried::Fload32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload32LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeG32(
            &mut self,
            operands: &carried::Fload64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fload64LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeG32(
            &mut self,
            operands: &carried::Fstore32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore32LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeG32(
            &mut self,
            operands: &carried::Fstore64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fstore64LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128O32(
            &mut self,
            operands: &carried::VLoad128O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad128O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeO32(
            &mut self,
            operands: &carried::Vstore128LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Vstore128LeO32,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128Z(
            &mut self,
            operands: &carried::VLoad128Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad128Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeZ(
            &mut self,
            operands: &carried::Vstore128LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Vstore128LeZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128G32(
            &mut self,
            operands: &carried::VLoad128G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad128G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeG32(
            &mut self,
            operands: &carried::Vstore128LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Vstore128LeG32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmov(&mut self, operands: &carried::Fmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fmov,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vmov(&mut self, operands: &carried::Vmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Vmov,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastIntFromFloat32(
            &mut self,
            operands: &carried::BitcastIntFromFloat32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BitcastIntFromFloat32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastIntFromFloat64(
            &mut self,
            operands: &carried::BitcastIntFromFloat64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BitcastIntFromFloat64,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastFloatFromInt32(
            &mut self,
            operands: &carried::BitcastFloatFromInt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BitcastFloatFromInt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastFloatFromInt64(
            &mut self,
            operands: &carried::BitcastFloatFromInt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::BitcastFloatFromInt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_FConst32(
            &mut self,
            operands: &carried::FConst32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FConst32,
            });
            Ok(())
        }

        #[inline]
        fn emit_FConst64(
            &mut self,
            operands: &carried::FConst64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FConst64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Feq32(&mut self, operands: &carried::Feq32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Feq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneq32(
            &mut self,
            operands: &carried::Fneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fneq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flt32(&mut self, operands: &carried::Flt32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Flt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flteq32(
            &mut self,
            operands: &carried::Flteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Flteq32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Feq64(&mut self, operands: &carried::Feq64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Feq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneq64(
            &mut self,
            operands: &carried::Fneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fneq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flt64(&mut self, operands: &carried::Flt64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Flt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flteq64(
            &mut self,
            operands: &carried::Flteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Flteq64,
            });
            Ok(())
        }

        #[inline]
        fn emit_FSelect32(
            &mut self,
            operands: &carried::FSelect32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FSelect32,
            });
            Ok(())
        }

        #[inline]
        fn emit_FSelect64(
            &mut self,
            operands: &carried::FSelect64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FSelect64,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromF64(
            &mut self,
            operands: &carried::F32FromF64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F32FromF64,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromF32(
            &mut self,
            operands: &carried::F64FromF32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F64FromF32,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX32S(
            &mut self,
            operands: &carried::F32FromX32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F32FromX32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX32U(
            &mut self,
            operands: &carried::F32FromX32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F32FromX32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX64S(
            &mut self,
            operands: &carried::F32FromX64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F32FromX64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX64U(
            &mut self,
            operands: &carried::F32FromX64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F32FromX64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX32S(
            &mut self,
            operands: &carried::F64FromX32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F64FromX32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX32U(
            &mut self,
            operands: &carried::F64FromX32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F64FromX32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX64S(
            &mut self,
            operands: &carried::F64FromX64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F64FromX64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX64U(
            &mut self,
            operands: &carried::F64FromX64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::F64FromX64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32S(
            &mut self,
            operands: &carried::X32FromF32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32U(
            &mut self,
            operands: &carried::X32FromF32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64S(
            &mut self,
            operands: &carried::X32FromF64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64U(
            &mut self,
            operands: &carried::X32FromF64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32S(
            &mut self,
            operands: &carried::X64FromF32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF32S,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32U(
            &mut self,
            operands: &carried::X64FromF32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF32U,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64S(
            &mut self,
            operands: &carried::X64FromF64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64U(
            &mut self,
            operands: &carried::X64FromF64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32SSat(
            &mut self,
            operands: &carried::X32FromF32SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF32SSat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32USat(
            &mut self,
            operands: &carried::X32FromF32USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF32USat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64SSat(
            &mut self,
            operands: &carried::X32FromF64SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF64SSat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64USat(
            &mut self,
            operands: &carried::X32FromF64USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X32FromF64USat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32SSat(
            &mut self,
            operands: &carried::X64FromF32SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF32SSat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32USat(
            &mut self,
            operands: &carried::X64FromF32USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF32USat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64SSat(
            &mut self,
            operands: &carried::X64FromF64SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF64SSat,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64USat(
            &mut self,
            operands: &carried::X64FromF64USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::X64FromF64USat,
            });
            Ok(())
        }

        #[inline]
        fn emit_FCopySign32(
            &mut self,
            operands: &carried::FCopySign32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FCopySign32,
            });
            Ok(())
        }

        #[inline]
        fn emit_FCopySign64(
            &mut self,
            operands: &carried::FCopySign64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FCopySign64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fadd32(
            &mut self,
            operands: &carried::Fadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fadd32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsub32(
            &mut self,
            operands: &carried::Fsub32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fsub32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmul32(
            &mut self,
            operands: &carried::Fmul32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fmul32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fdiv32(
            &mut self,
            operands: &carried::Fdiv32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fdiv32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmaximum32(
            &mut self,
            operands: &carried::Fmaximum32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fmaximum32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fminimum32(
            &mut self,
            operands: &carried::Fminimum32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fminimum32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ftrunc32(
            &mut self,
            operands: &carried::Ftrunc32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Ftrunc32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ffloor32(
            &mut self,
            operands: &carried::Ffloor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Ffloor32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fceil32(
            &mut self,
            operands: &carried::Fceil32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fceil32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fnearest32(
            &mut self,
            operands: &carried::Fnearest32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fnearest32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsqrt32(
            &mut self,
            operands: &carried::Fsqrt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fsqrt32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneg32(
            &mut self,
            operands: &carried::Fneg32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fneg32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fabs32(
            &mut self,
            operands: &carried::Fabs32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fabs32,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fadd64(
            &mut self,
            operands: &carried::Fadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fadd64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsub64(
            &mut self,
            operands: &carried::Fsub64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fsub64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmul64(
            &mut self,
            operands: &carried::Fmul64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fmul64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fdiv64(
            &mut self,
            operands: &carried::Fdiv64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fdiv64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmaximum64(
            &mut self,
            operands: &carried::Fmaximum64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fmaximum64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fminimum64(
            &mut self,
            operands: &carried::Fminimum64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fminimum64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ftrunc64(
            &mut self,
            operands: &carried::Ftrunc64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Ftrunc64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ffloor64(
            &mut self,
            operands: &carried::Ffloor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Ffloor64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fceil64(
            &mut self,
            operands: &carried::Fceil64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fceil64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fnearest64(
            &mut self,
            operands: &carried::Fnearest64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fnearest64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsqrt64(
            &mut self,
            operands: &carried::Fsqrt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fsqrt64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneg64(
            &mut self,
            operands: &carried::Fneg64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fneg64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fabs64(
            &mut self,
            operands: &carried::Fabs64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Fabs64,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vconst128(
            &mut self,
            operands: &carried::Vconst128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Vconst128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad8x8SZ(
            &mut self,
            operands: &carried::VLoad8x8SZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad8x8SZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad8x8UZ(
            &mut self,
            operands: &carried::VLoad8x8UZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad8x8UZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad16x4LeSZ(
            &mut self,
            operands: &carried::VLoad16x4LeSZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad16x4LeSZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad16x4LeUZ(
            &mut self,
            operands: &carried::VLoad16x4LeUZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad16x4LeUZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad32x2LeSZ(
            &mut self,
            operands: &carried::VLoad32x2LeSZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad32x2LeSZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad32x2LeUZ(
            &mut self,
            operands: &carried::VLoad32x2LeUZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VLoad32x2LeUZ,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV8x16(
            &mut self,
            operands: &carried::XExtractV8x16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XExtractV8x16,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV16x8(
            &mut self,
            operands: &carried::XExtractV16x8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XExtractV16x8,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV32x4(
            &mut self,
            operands: &carried::XExtractV32x4<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XExtractV32x4,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV64x2(
            &mut self,
            operands: &carried::XExtractV64x2<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XExtractV64x2,
            });
            Ok(())
        }

        #[inline]
        fn emit_FExtractV32x4(
            &mut self,
            operands: &carried::FExtractV32x4<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FExtractV32x4,
            });
            Ok(())
        }

        #[inline]
        fn emit_FExtractV64x2(
            &mut self,
            operands: &carried::FExtractV64x2<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FExtractV64x2,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX8(
            &mut self,
            operands: &carried::VInsertX8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertX8,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX16(
            &mut self,
            operands: &carried::VInsertX16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertX16,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX32(
            &mut self,
            operands: &carried::VInsertX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX64(
            &mut self,
            operands: &carried::VInsertX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertF32(
            &mut self,
            operands: &carried::VInsertF32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertF32,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertF64(
            &mut self,
            operands: &carried::VInsertF64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VInsertF64,
            });
            Ok(())
        }

        #[inline]
        fn emit_VShuffle(
            &mut self,
            operands: &carried::VShuffle<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VShuffle,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd128(
            &mut self,
            operands: &carried::Xadd128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xadd128,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub128(
            &mut self,
            operands: &carried::Xsub128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xsub128,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xwidemul64S(
            &mut self,
            operands: &carried::Xwidemul64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xwidemul64S,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xwidemul64U(
            &mut self,
            operands: &carried::Xwidemul64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::Xwidemul64U,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI8(
            &mut self,
            operands: &carried::AtomicLoadI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI16Little(
            &mut self,
            operands: &carried::AtomicLoadI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI16Big(
            &mut self,
            operands: &carried::AtomicLoadI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI32Little(
            &mut self,
            operands: &carried::AtomicLoadI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI32Big(
            &mut self,
            operands: &carried::AtomicLoadI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI64Little(
            &mut self,
            operands: &carried::AtomicLoadI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI64Big(
            &mut self,
            operands: &carried::AtomicLoadI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicLoadI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI8(
            &mut self,
            operands: &carried::AtomicStoreI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI16Little(
            &mut self,
            operands: &carried::AtomicStoreI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI16Big(
            &mut self,
            operands: &carried::AtomicStoreI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI32Little(
            &mut self,
            operands: &carried::AtomicStoreI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI32Big(
            &mut self,
            operands: &carried::AtomicStoreI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI64Little(
            &mut self,
            operands: &carried::AtomicStoreI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI64Big(
            &mut self,
            operands: &carried::AtomicStoreI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicStoreI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI8(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Little(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Big(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Little(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Big(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Little(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Big(
            &mut self,
            operands: &carried::AtomicCompareAndSwapI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicCompareAndSwapI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI8(
            &mut self,
            operands: &carried::AtomicAddI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI16Little(
            &mut self,
            operands: &carried::AtomicAddI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI16Big(
            &mut self,
            operands: &carried::AtomicAddI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI32Little(
            &mut self,
            operands: &carried::AtomicAddI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI32Big(
            &mut self,
            operands: &carried::AtomicAddI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI64Little(
            &mut self,
            operands: &carried::AtomicAddI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI64Big(
            &mut self,
            operands: &carried::AtomicAddI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAddI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI8(
            &mut self,
            operands: &carried::AtomicSubI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI16Little(
            &mut self,
            operands: &carried::AtomicSubI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI16Big(
            &mut self,
            operands: &carried::AtomicSubI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI32Little(
            &mut self,
            operands: &carried::AtomicSubI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI32Big(
            &mut self,
            operands: &carried::AtomicSubI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI64Little(
            &mut self,
            operands: &carried::AtomicSubI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI64Big(
            &mut self,
            operands: &carried::AtomicSubI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSubI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI8(
            &mut self,
            operands: &carried::AtomicAndI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI16Little(
            &mut self,
            operands: &carried::AtomicAndI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI16Big(
            &mut self,
            operands: &carried::AtomicAndI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI32Little(
            &mut self,
            operands: &carried::AtomicAndI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI32Big(
            &mut self,
            operands: &carried::AtomicAndI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI64Little(
            &mut self,
            operands: &carried::AtomicAndI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI64Big(
            &mut self,
            operands: &carried::AtomicAndI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicAndI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI8(
            &mut self,
            operands: &carried::AtomicNandI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI16Little(
            &mut self,
            operands: &carried::AtomicNandI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI16Big(
            &mut self,
            operands: &carried::AtomicNandI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI32Little(
            &mut self,
            operands: &carried::AtomicNandI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI32Big(
            &mut self,
            operands: &carried::AtomicNandI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI64Little(
            &mut self,
            operands: &carried::AtomicNandI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI64Big(
            &mut self,
            operands: &carried::AtomicNandI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicNandI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI8(
            &mut self,
            operands: &carried::AtomicOrI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI16Little(
            &mut self,
            operands: &carried::AtomicOrI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI16Big(
            &mut self,
            operands: &carried::AtomicOrI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI32Little(
            &mut self,
            operands: &carried::AtomicOrI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI32Big(
            &mut self,
            operands: &carried::AtomicOrI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI64Little(
            &mut self,
            operands: &carried::AtomicOrI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI64Big(
            &mut self,
            operands: &carried::AtomicOrI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicOrI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI8(
            &mut self,
            operands: &carried::AtomicXorI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI16Little(
            &mut self,
            operands: &carried::AtomicXorI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI16Big(
            &mut self,
            operands: &carried::AtomicXorI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI32Little(
            &mut self,
            operands: &carried::AtomicXorI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI32Big(
            &mut self,
            operands: &carried::AtomicXorI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI64Little(
            &mut self,
            operands: &carried::AtomicXorI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI64Big(
            &mut self,
            operands: &carried::AtomicXorI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicXorI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI8(
            &mut self,
            operands: &carried::AtomicExchangeI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI16Little(
            &mut self,
            operands: &carried::AtomicExchangeI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI16Big(
            &mut self,
            operands: &carried::AtomicExchangeI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI32Little(
            &mut self,
            operands: &carried::AtomicExchangeI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI32Big(
            &mut self,
            operands: &carried::AtomicExchangeI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI64Little(
            &mut self,
            operands: &carried::AtomicExchangeI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI64Big(
            &mut self,
            operands: &carried::AtomicExchangeI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicExchangeI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI8(
            &mut self,
            operands: &carried::AtomicSignedMinI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI16Little(
            &mut self,
            operands: &carried::AtomicSignedMinI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI16Big(
            &mut self,
            operands: &carried::AtomicSignedMinI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI32Little(
            &mut self,
            operands: &carried::AtomicSignedMinI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI32Big(
            &mut self,
            operands: &carried::AtomicSignedMinI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI64Little(
            &mut self,
            operands: &carried::AtomicSignedMinI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI64Big(
            &mut self,
            operands: &carried::AtomicSignedMinI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMinI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI8(
            &mut self,
            operands: &carried::AtomicSignedMaxI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Little(
            &mut self,
            operands: &carried::AtomicSignedMaxI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Big(
            &mut self,
            operands: &carried::AtomicSignedMaxI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Little(
            &mut self,
            operands: &carried::AtomicSignedMaxI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Big(
            &mut self,
            operands: &carried::AtomicSignedMaxI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Little(
            &mut self,
            operands: &carried::AtomicSignedMaxI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Big(
            &mut self,
            operands: &carried::AtomicSignedMaxI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicSignedMaxI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI8(
            &mut self,
            operands: &carried::AtomicUnsignedMinI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Little(
            &mut self,
            operands: &carried::AtomicUnsignedMinI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Big(
            &mut self,
            operands: &carried::AtomicUnsignedMinI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Little(
            &mut self,
            operands: &carried::AtomicUnsignedMinI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Big(
            &mut self,
            operands: &carried::AtomicUnsignedMinI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Little(
            &mut self,
            operands: &carried::AtomicUnsignedMinI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Big(
            &mut self,
            operands: &carried::AtomicUnsignedMinI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMinI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI8(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI8,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Little(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI16Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Big(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI16Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Little(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI32Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Big(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI32Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Little(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI64Little,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Big(
            &mut self,
            operands: &carried::AtomicUnsignedMaxI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicUnsignedMaxI64Big,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicFence(
            &mut self,
            operands: &carried::AtomicFence<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::AtomicFence,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X128(
            &mut self,
            operands: &carried::VectorSplat8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSplat8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX128(
            &mut self,
            operands: &carried::VectorLoadX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorLoadX128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX128(
            &mut self,
            operands: &carried::VectorStoreX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorStoreX128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X128(
            &mut self,
            operands: &carried::VectorCompareEq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareEq8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX128(
            &mut self,
            operands: &carried::VectorAndX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorAndX128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX128(
            &mut self,
            operands: &carried::VectorOrX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorOrX128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X128(
            &mut self,
            operands: &carried::VectorBitmask8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorBitmask8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X128(
            &mut self,
            operands: &carried::VectorSwizzle8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSwizzle8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X128(
            &mut self,
            operands: &carried::VectorShiftLeft8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftLeft8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X128(
            &mut self,
            operands: &carried::VectorShiftRightUnsigned8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightUnsigned8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X128(
            &mut self,
            operands: &carried::VectorShiftRightSigned8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightSigned8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X128(
            &mut self,
            operands: &carried::VectorShuffle8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShuffle8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareSlt8X128(
            &mut self,
            operands: &carried::VectorCompareSlt8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareSlt8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareSlteq8X128(
            &mut self,
            operands: &carried::VectorCompareSlteq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareSlteq8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareUlt8X128(
            &mut self,
            operands: &carried::VectorCompareUlt8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareUlt8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareUlteq8X128(
            &mut self,
            operands: &carried::VectorCompareUlteq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareUlteq8X128,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X256(
            &mut self,
            operands: &carried::VectorSplat8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSplat8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX256(
            &mut self,
            operands: &carried::VectorLoadX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorLoadX256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX256(
            &mut self,
            operands: &carried::VectorStoreX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorStoreX256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X256(
            &mut self,
            operands: &carried::VectorCompareEq8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareEq8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX256(
            &mut self,
            operands: &carried::VectorAndX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorAndX256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX256(
            &mut self,
            operands: &carried::VectorOrX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorOrX256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X256(
            &mut self,
            operands: &carried::VectorBitmask8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorBitmask8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X256(
            &mut self,
            operands: &carried::VectorSwizzle8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSwizzle8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X256(
            &mut self,
            operands: &carried::VectorShiftLeft8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftLeft8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X256(
            &mut self,
            operands: &carried::VectorShiftRightUnsigned8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightUnsigned8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X256(
            &mut self,
            operands: &carried::VectorShiftRightSigned8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightSigned8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X256(
            &mut self,
            operands: &carried::VectorShuffle8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShuffle8X256,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X512(
            &mut self,
            operands: &carried::VectorSplat8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSplat8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX512(
            &mut self,
            operands: &carried::VectorLoadX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorLoadX512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX512(
            &mut self,
            operands: &carried::VectorStoreX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorStoreX512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X512(
            &mut self,
            operands: &carried::VectorCompareEq8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorCompareEq8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX512(
            &mut self,
            operands: &carried::VectorAndX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorAndX512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX512(
            &mut self,
            operands: &carried::VectorOrX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorOrX512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X512(
            &mut self,
            operands: &carried::VectorBitmask8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorBitmask8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X512(
            &mut self,
            operands: &carried::VectorSwizzle8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorSwizzle8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X512(
            &mut self,
            operands: &carried::VectorShiftLeft8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftLeft8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X512(
            &mut self,
            operands: &carried::VectorShiftRightUnsigned8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightUnsigned8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X512(
            &mut self,
            operands: &carried::VectorShiftRightSigned8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShiftRightSigned8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X512(
            &mut self,
            operands: &carried::VectorShuffle8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorShuffle8X512,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32O64(
            &mut self,
            operands: &carried::XLoad8U32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32O64(
            &mut self,
            operands: &carried::XLoad8S32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32O64(
            &mut self,
            operands: &carried::XLoad16LeU32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32O64(
            &mut self,
            operands: &carried::XLoad16LeS32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeO64(
            &mut self,
            operands: &carried::XLoad32LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeO64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeO64(
            &mut self,
            operands: &carried::XLoad64LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeO64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8O64(
            &mut self,
            operands: &carried::XStore8O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeO64(
            &mut self,
            operands: &carried::XStore16LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeO64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeO64(
            &mut self,
            operands: &carried::XStore32LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeO64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeO64(
            &mut self,
            operands: &carried::XStore64LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeO64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G64(
            &mut self,
            operands: &carried::XLoad8U32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G64(
            &mut self,
            operands: &carried::XLoad8S32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G64(
            &mut self,
            operands: &carried::XLoad16LeU32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G64(
            &mut self,
            operands: &carried::XLoad16LeS32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG64(
            &mut self,
            operands: &carried::XLoad32LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeG64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG64(
            &mut self,
            operands: &carried::XLoad64LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeG64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G64(
            &mut self,
            operands: &carried::XStore8G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG64(
            &mut self,
            operands: &carried::XStore16LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeG64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG64(
            &mut self,
            operands: &carried::XStore32LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeG64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG64(
            &mut self,
            operands: &carried::XStore64LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeG64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64O32(
            &mut self,
            operands: &carried::XLoad32LeS64O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64Z(
            &mut self,
            operands: &carried::XLoad32LeS64Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64Z,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G32(
            &mut self,
            operands: &carried::XLoad32LeS64G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64G32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G32Bne(
            &mut self,
            operands: &carried::XLoad32LeS64G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64G32Bne,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64O64(
            &mut self,
            operands: &carried::XLoad32LeS64O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64O64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G64(
            &mut self,
            operands: &carried::XLoad32LeS64G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64G64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32BeS64O32(
            &mut self,
            operands: &carried::XLoad32BeS64O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32BeS64O32,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorXorX128(
            &mut self,
            operands: &carried::VectorXorX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::VectorXorX128,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32X32(
            &mut self,
            operands: &carried::XLoad8U32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32X32(
            &mut self,
            operands: &carried::XLoad8S32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32X32(
            &mut self,
            operands: &carried::XLoad16LeU32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32X32(
            &mut self,
            operands: &carried::XLoad16LeS32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeX32(
            &mut self,
            operands: &carried::XLoad32LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeX32(
            &mut self,
            operands: &carried::XLoad64LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64X32(
            &mut self,
            operands: &carried::XLoad32LeS64X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8X32(
            &mut self,
            operands: &carried::XStore8X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8X32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeX32(
            &mut self,
            operands: &carried::XStore16LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeX32(
            &mut self,
            operands: &carried::XStore32LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeX32(
            &mut self,
            operands: &carried::XStore64LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeX32,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32X64(
            &mut self,
            operands: &carried::XLoad8U32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8U32X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32X64(
            &mut self,
            operands: &carried::XLoad8S32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad8S32X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32X64(
            &mut self,
            operands: &carried::XLoad16LeU32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeU32X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32X64(
            &mut self,
            operands: &carried::XLoad16LeS32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad16LeS32X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeX64(
            &mut self,
            operands: &carried::XLoad32LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeX64(
            &mut self,
            operands: &carried::XLoad64LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad64LeX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64X64(
            &mut self,
            operands: &carried::XLoad32LeS64X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XLoad32LeS64X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8X64(
            &mut self,
            operands: &carried::XStore8X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore8X64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeX64(
            &mut self,
            operands: &carried::XStore16LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore16LeX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeX64(
            &mut self,
            operands: &carried::XStore32LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore32LeX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeX64(
            &mut self,
            operands: &carried::XStore64LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::XStore64LeX64,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy(
            &mut self,
            operands: &carried::MemoryCopy<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemoryCopy,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryMove(
            &mut self,
            operands: &carried::MemoryMove<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemoryMove,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemorySet(
            &mut self,
            operands: &carried::MemorySet<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemorySet,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCompare(
            &mut self,
            operands: &carried::MemoryCompare<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemoryCompare,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy8(
            &mut self,
            operands: &carried::MemoryCopy8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemoryCopy8,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy64(
            &mut self,
            operands: &carried::MemoryCopy64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::MemoryCopy64,
            });
            Ok(())
        }

        #[inline]
        fn emit_DataAddress(
            &mut self,
            operands: &carried::DataAddress<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::DataAddress,
            });
            Ok(())
        }

        #[inline]
        fn emit_FunctionAddress(
            &mut self,
            operands: &carried::FunctionAddress<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: format!("{operands:?}"),
                row: Opcode::FunctionAddress,
            });
            Ok(())
        }

        #[inline]
        fn select(
            &self,
            _selecting: Selecting<'_, '_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn finish(
            &self,
            _finishing: Finishing<'_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn open(&mut self, _record: u32) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn close(&mut self) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
            Ok(())
        }
    }

    impl Emitter for Forgetting {
        type Emit = ();

        const REGISTERS: usize = 0;

        #[inline]
        fn emit_Nop(&mut self, _operands: &carried::Nop<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ret(&mut self, _operands: &carried::Ret<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call(&mut self, _operands: &carried::Call<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call1(&mut self, _operands: &carried::Call1<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call2(&mut self, _operands: &carried::Call2<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call3(&mut self, _operands: &carried::Call3<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Call4(&mut self, _operands: &carried::Call4<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_CallIndirect(
            &mut self,
            _operands: &carried::CallIndirect<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Jump(&mut self, _operands: &carried::Jump<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIf(&mut self, _operands: &carried::BrIf<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfNot(
            &mut self,
            _operands: &carried::BrIfNot<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32(
            &mut self,
            _operands: &carried::BrIfXeq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32(
            &mut self,
            _operands: &carried::BrIfXneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32(
            &mut self,
            _operands: &carried::BrIfXslt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32(
            &mut self,
            _operands: &carried::BrIfXslteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32(
            &mut self,
            _operands: &carried::BrIfXult32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32(
            &mut self,
            _operands: &carried::BrIfXulteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64(
            &mut self,
            _operands: &carried::BrIfXeq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64(
            &mut self,
            _operands: &carried::BrIfXneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64(
            &mut self,
            _operands: &carried::BrIfXslt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64(
            &mut self,
            _operands: &carried::BrIfXslteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64(
            &mut self,
            _operands: &carried::BrIfXult64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64(
            &mut self,
            _operands: &carried::BrIfXulteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32I8(
            &mut self,
            _operands: &carried::BrIfXeq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq32I32(
            &mut self,
            _operands: &carried::BrIfXeq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32I8(
            &mut self,
            _operands: &carried::BrIfXneq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq32I32(
            &mut self,
            _operands: &carried::BrIfXneq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32I8(
            &mut self,
            _operands: &carried::BrIfXslt32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt32I32(
            &mut self,
            _operands: &carried::BrIfXslt32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt32I8(
            &mut self,
            _operands: &carried::BrIfXsgt32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt32I32(
            &mut self,
            _operands: &carried::BrIfXsgt32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32I8(
            &mut self,
            _operands: &carried::BrIfXslteq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq32I32(
            &mut self,
            _operands: &carried::BrIfXslteq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq32I8(
            &mut self,
            _operands: &carried::BrIfXsgteq32I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq32I32(
            &mut self,
            _operands: &carried::BrIfXsgteq32I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32U8(
            &mut self,
            _operands: &carried::BrIfXult32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult32U32(
            &mut self,
            _operands: &carried::BrIfXult32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32U8(
            &mut self,
            _operands: &carried::BrIfXulteq32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq32U32(
            &mut self,
            _operands: &carried::BrIfXulteq32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt32U8(
            &mut self,
            _operands: &carried::BrIfXugt32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt32U32(
            &mut self,
            _operands: &carried::BrIfXugt32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq32U8(
            &mut self,
            _operands: &carried::BrIfXugteq32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq32U32(
            &mut self,
            _operands: &carried::BrIfXugteq32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64I8(
            &mut self,
            _operands: &carried::BrIfXeq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXeq64I32(
            &mut self,
            _operands: &carried::BrIfXeq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64I8(
            &mut self,
            _operands: &carried::BrIfXneq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXneq64I32(
            &mut self,
            _operands: &carried::BrIfXneq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64I8(
            &mut self,
            _operands: &carried::BrIfXslt64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslt64I32(
            &mut self,
            _operands: &carried::BrIfXslt64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt64I8(
            &mut self,
            _operands: &carried::BrIfXsgt64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgt64I32(
            &mut self,
            _operands: &carried::BrIfXsgt64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64I8(
            &mut self,
            _operands: &carried::BrIfXslteq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXslteq64I32(
            &mut self,
            _operands: &carried::BrIfXslteq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq64I8(
            &mut self,
            _operands: &carried::BrIfXsgteq64I8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXsgteq64I32(
            &mut self,
            _operands: &carried::BrIfXsgteq64I32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64U8(
            &mut self,
            _operands: &carried::BrIfXult64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXult64U32(
            &mut self,
            _operands: &carried::BrIfXult64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64U8(
            &mut self,
            _operands: &carried::BrIfXulteq64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXulteq64U32(
            &mut self,
            _operands: &carried::BrIfXulteq64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt64U8(
            &mut self,
            _operands: &carried::BrIfXugt64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugt64U32(
            &mut self,
            _operands: &carried::BrIfXugt64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq64U8(
            &mut self,
            _operands: &carried::BrIfXugteq64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrIfXugteq64U32(
            &mut self,
            _operands: &carried::BrIfXugteq64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BrTable32(
            &mut self,
            _operands: &carried::BrTable32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmov(&mut self, _operands: &carried::Xmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xzero(&mut self, _operands: &carried::Xzero<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xone(&mut self, _operands: &carried::Xone<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst8(
            &mut self,
            _operands: &carried::Xconst8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst16(
            &mut self,
            _operands: &carried::Xconst16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst32(
            &mut self,
            _operands: &carried::Xconst32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xconst64(
            &mut self,
            _operands: &carried::Xconst64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32(
            &mut self,
            _operands: &carried::Xadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32U8(
            &mut self,
            _operands: &carried::Xadd32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32U32(
            &mut self,
            _operands: &carried::Xadd32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64(
            &mut self,
            _operands: &carried::Xadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64U8(
            &mut self,
            _operands: &carried::Xadd64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64U32(
            &mut self,
            _operands: &carried::Xadd64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmadd32(
            &mut self,
            _operands: &carried::Xmadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmadd64(
            &mut self,
            _operands: &carried::Xmadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32(
            &mut self,
            _operands: &carried::Xsub32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32U8(
            &mut self,
            _operands: &carried::Xsub32U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub32U32(
            &mut self,
            _operands: &carried::Xsub32U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64(
            &mut self,
            _operands: &carried::Xsub64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64U8(
            &mut self,
            _operands: &carried::Xsub64U8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub64U32(
            &mut self,
            _operands: &carried::Xsub64U32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMul32(
            &mut self,
            _operands: &carried::XMul32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul32S8(
            &mut self,
            _operands: &carried::Xmul32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul32S32(
            &mut self,
            _operands: &carried::Xmul32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMul64(
            &mut self,
            _operands: &carried::XMul64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul64S8(
            &mut self,
            _operands: &carried::Xmul64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmul64S32(
            &mut self,
            _operands: &carried::Xmul64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xctz32(
            &mut self,
            _operands: &carried::Xctz32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xctz64(
            &mut self,
            _operands: &carried::Xctz64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xclz32(
            &mut self,
            _operands: &carried::Xclz32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xclz64(
            &mut self,
            _operands: &carried::Xclz64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpopcnt32(
            &mut self,
            _operands: &carried::Xpopcnt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpopcnt64(
            &mut self,
            _operands: &carried::Xpopcnt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotl32(
            &mut self,
            _operands: &carried::Xrotl32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotl64(
            &mut self,
            _operands: &carried::Xrotl64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotr32(
            &mut self,
            _operands: &carried::Xrotr32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xrotr64(
            &mut self,
            _operands: &carried::Xrotr64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl32(
            &mut self,
            _operands: &carried::Xshl32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32S(
            &mut self,
            _operands: &carried::Xshr32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32U(
            &mut self,
            _operands: &carried::Xshr32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl64(
            &mut self,
            _operands: &carried::Xshl64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64S(
            &mut self,
            _operands: &carried::Xshr64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64U(
            &mut self,
            _operands: &carried::Xshr64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl32U6(
            &mut self,
            _operands: &carried::Xshl32U6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32SU6(
            &mut self,
            _operands: &carried::Xshr32SU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr32UU6(
            &mut self,
            _operands: &carried::Xshr32UU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshl64U6(
            &mut self,
            _operands: &carried::Xshl64U6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64SU6(
            &mut self,
            _operands: &carried::Xshr64SU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xshr64UU6(
            &mut self,
            _operands: &carried::Xshr64UU6<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneg32(
            &mut self,
            _operands: &carried::Xneg32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneg64(
            &mut self,
            _operands: &carried::Xneg64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xeq64(&mut self, _operands: &carried::Xeq64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneq64(
            &mut self,
            _operands: &carried::Xneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslt64(
            &mut self,
            _operands: &carried::Xslt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslteq64(
            &mut self,
            _operands: &carried::Xslteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xult64(
            &mut self,
            _operands: &carried::Xult64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xulteq64(
            &mut self,
            _operands: &carried::Xulteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xeq32(&mut self, _operands: &carried::Xeq32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xneq32(
            &mut self,
            _operands: &carried::Xneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslt32(
            &mut self,
            _operands: &carried::Xslt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xslteq32(
            &mut self,
            _operands: &carried::Xslteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xult32(
            &mut self,
            _operands: &carried::Xult32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xulteq32(
            &mut self,
            _operands: &carried::Xulteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32O32(
            &mut self,
            _operands: &carried::XLoad8U32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32O32(
            &mut self,
            _operands: &carried::XLoad8S32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32O32(
            &mut self,
            _operands: &carried::XLoad16LeU32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32O32(
            &mut self,
            _operands: &carried::XLoad16LeS32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeO32(
            &mut self,
            _operands: &carried::XLoad32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeO32(
            &mut self,
            _operands: &carried::XLoad64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8O32(
            &mut self,
            _operands: &carried::XStore8O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeO32(
            &mut self,
            _operands: &carried::XStore16LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeO32(
            &mut self,
            _operands: &carried::XStore32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeO32(
            &mut self,
            _operands: &carried::XStore64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32Z(
            &mut self,
            _operands: &carried::XLoad8U32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32Z(
            &mut self,
            _operands: &carried::XLoad8S32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32Z(
            &mut self,
            _operands: &carried::XLoad16LeU32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32Z(
            &mut self,
            _operands: &carried::XLoad16LeS32Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeZ(
            &mut self,
            _operands: &carried::XLoad32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeZ(
            &mut self,
            _operands: &carried::XLoad64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8Z(
            &mut self,
            _operands: &carried::XStore8Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeZ(
            &mut self,
            _operands: &carried::XStore16LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeZ(
            &mut self,
            _operands: &carried::XStore32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeZ(
            &mut self,
            _operands: &carried::XStore64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G32(
            &mut self,
            _operands: &carried::XLoad8U32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G32(
            &mut self,
            _operands: &carried::XLoad8S32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G32(
            &mut self,
            _operands: &carried::XLoad16LeU32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G32(
            &mut self,
            _operands: &carried::XLoad16LeS32G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG32(
            &mut self,
            _operands: &carried::XLoad32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG32(
            &mut self,
            _operands: &carried::XLoad64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G32(
            &mut self,
            _operands: &carried::XStore8G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG32(
            &mut self,
            _operands: &carried::XStore16LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG32(
            &mut self,
            _operands: &carried::XStore32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG32(
            &mut self,
            _operands: &carried::XStore64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G32Bne(
            &mut self,
            _operands: &carried::XLoad8U32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G32Bne(
            &mut self,
            _operands: &carried::XLoad8S32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G32Bne(
            &mut self,
            _operands: &carried::XLoad16LeU32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G32Bne(
            &mut self,
            _operands: &carried::XLoad16LeS32G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG32Bne(
            &mut self,
            _operands: &carried::XLoad32LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG32Bne(
            &mut self,
            _operands: &carried::XLoad64LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G32Bne(
            &mut self,
            _operands: &carried::XStore8G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG32Bne(
            &mut self,
            _operands: &carried::XStore16LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG32Bne(
            &mut self,
            _operands: &carried::XStore32LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG32Bne(
            &mut self,
            _operands: &carried::XStore64LeG32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_PushFrame(
            &mut self,
            _operands: &carried::PushFrame<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_PopFrame(
            &mut self,
            _operands: &carried::PopFrame<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_PushFrameSave(
            &mut self,
            _operands: &carried::PushFrameSave<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_PopFrameRestore(
            &mut self,
            _operands: &carried::PopFrameRestore<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_StackAlloc32(
            &mut self,
            _operands: &carried::StackAlloc32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_StackFree32(
            &mut self,
            _operands: &carried::StackFree32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext8(&mut self, _operands: &carried::Zext8<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext16(
            &mut self,
            _operands: &carried::Zext16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Zext32(
            &mut self,
            _operands: &carried::Zext32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext8(&mut self, _operands: &carried::Sext8<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext16(
            &mut self,
            _operands: &carried::Sext16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Sext32(
            &mut self,
            _operands: &carried::Sext32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XAbs32(
            &mut self,
            _operands: &carried::XAbs32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XAbs64(
            &mut self,
            _operands: &carried::XAbs64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv32S(
            &mut self,
            _operands: &carried::XDiv32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv64S(
            &mut self,
            _operands: &carried::XDiv64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv32U(
            &mut self,
            _operands: &carried::XDiv32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XDiv64U(
            &mut self,
            _operands: &carried::XDiv64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem32S(
            &mut self,
            _operands: &carried::XRem32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem64S(
            &mut self,
            _operands: &carried::XRem64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem32U(
            &mut self,
            _operands: &carried::XRem32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XRem64U(
            &mut self,
            _operands: &carried::XRem64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBand32(
            &mut self,
            _operands: &carried::XBand32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband32S8(
            &mut self,
            _operands: &carried::Xband32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband32S32(
            &mut self,
            _operands: &carried::Xband32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBand64(
            &mut self,
            _operands: &carried::XBand64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband64S8(
            &mut self,
            _operands: &carried::Xband64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xband64S32(
            &mut self,
            _operands: &carried::Xband64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBor32(
            &mut self,
            _operands: &carried::XBor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor32S8(
            &mut self,
            _operands: &carried::Xbor32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor32S32(
            &mut self,
            _operands: &carried::Xbor32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBor64(
            &mut self,
            _operands: &carried::XBor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor64S8(
            &mut self,
            _operands: &carried::Xbor64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbor64S32(
            &mut self,
            _operands: &carried::Xbor64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBxor32(
            &mut self,
            _operands: &carried::XBxor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor32S8(
            &mut self,
            _operands: &carried::Xbxor32S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor32S32(
            &mut self,
            _operands: &carried::Xbxor32S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBxor64(
            &mut self,
            _operands: &carried::XBxor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor64S8(
            &mut self,
            _operands: &carried::Xbxor64S8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbxor64S32(
            &mut self,
            _operands: &carried::Xbxor64S32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBnot32(
            &mut self,
            _operands: &carried::XBnot32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XBnot64(
            &mut self,
            _operands: &carried::XBnot64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin32U(
            &mut self,
            _operands: &carried::Xmin32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin32S(
            &mut self,
            _operands: &carried::Xmin32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax32U(
            &mut self,
            _operands: &carried::Xmax32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax32S(
            &mut self,
            _operands: &carried::Xmax32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin64U(
            &mut self,
            _operands: &carried::Xmin64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmin64S(
            &mut self,
            _operands: &carried::Xmin64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax64U(
            &mut self,
            _operands: &carried::Xmax64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xmax64S(
            &mut self,
            _operands: &carried::Xmax64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XSelect32(
            &mut self,
            _operands: &carried::XSelect32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XSelect64(
            &mut self,
            _operands: &carried::XSelect64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Trap(&mut self, _operands: &carried::Trap<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_CallIndirectHost(
            &mut self,
            _operands: &carried::CallIndirectHost<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xpcadd(
            &mut self,
            _operands: &carried::Xpcadd<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XmovFp(
            &mut self,
            _operands: &carried::XmovFp<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XmovLr(
            &mut self,
            _operands: &carried::XmovLr<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Bswap32(
            &mut self,
            _operands: &carried::Bswap32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Bswap64(
            &mut self,
            _operands: &carried::Bswap64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd32UoverflowTrap(
            &mut self,
            _operands: &carried::Xadd32UoverflowTrap<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd64UoverflowTrap(
            &mut self,
            _operands: &carried::Xadd64UoverflowTrap<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMulHi64S(
            &mut self,
            _operands: &carried::XMulHi64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XMulHi64U(
            &mut self,
            _operands: &carried::XMulHi64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbmask32(
            &mut self,
            _operands: &carried::Xbmask32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xbmask64(
            &mut self,
            _operands: &carried::Xbmask64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16BeU32O32(
            &mut self,
            _operands: &carried::XLoad16BeU32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16BeS32O32(
            &mut self,
            _operands: &carried::XLoad16BeS32O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32BeO32(
            &mut self,
            _operands: &carried::XLoad32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64BeO32(
            &mut self,
            _operands: &carried::XLoad64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16BeO32(
            &mut self,
            _operands: &carried::XStore16BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32BeO32(
            &mut self,
            _operands: &carried::XStore32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64BeO32(
            &mut self,
            _operands: &carried::XStore64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32BeO32(
            &mut self,
            _operands: &carried::Fload32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64BeO32(
            &mut self,
            _operands: &carried::Fload64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32BeO32(
            &mut self,
            _operands: &carried::Fstore32BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64BeO32(
            &mut self,
            _operands: &carried::Fstore64BeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeO32(
            &mut self,
            _operands: &carried::Fload32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeO32(
            &mut self,
            _operands: &carried::Fload64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeO32(
            &mut self,
            _operands: &carried::Fstore32LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeO32(
            &mut self,
            _operands: &carried::Fstore64LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeZ(
            &mut self,
            _operands: &carried::Fload32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeZ(
            &mut self,
            _operands: &carried::Fload64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeZ(
            &mut self,
            _operands: &carried::Fstore32LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeZ(
            &mut self,
            _operands: &carried::Fstore64LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload32LeG32(
            &mut self,
            _operands: &carried::Fload32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fload64LeG32(
            &mut self,
            _operands: &carried::Fload64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore32LeG32(
            &mut self,
            _operands: &carried::Fstore32LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fstore64LeG32(
            &mut self,
            _operands: &carried::Fstore64LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128O32(
            &mut self,
            _operands: &carried::VLoad128O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeO32(
            &mut self,
            _operands: &carried::Vstore128LeO32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128Z(
            &mut self,
            _operands: &carried::VLoad128Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeZ(
            &mut self,
            _operands: &carried::Vstore128LeZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad128G32(
            &mut self,
            _operands: &carried::VLoad128G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vstore128LeG32(
            &mut self,
            _operands: &carried::Vstore128LeG32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmov(&mut self, _operands: &carried::Fmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vmov(&mut self, _operands: &carried::Vmov<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastIntFromFloat32(
            &mut self,
            _operands: &carried::BitcastIntFromFloat32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastIntFromFloat64(
            &mut self,
            _operands: &carried::BitcastIntFromFloat64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastFloatFromInt32(
            &mut self,
            _operands: &carried::BitcastFloatFromInt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_BitcastFloatFromInt64(
            &mut self,
            _operands: &carried::BitcastFloatFromInt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FConst32(
            &mut self,
            _operands: &carried::FConst32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FConst64(
            &mut self,
            _operands: &carried::FConst64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Feq32(&mut self, _operands: &carried::Feq32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneq32(
            &mut self,
            _operands: &carried::Fneq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flt32(&mut self, _operands: &carried::Flt32<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flteq32(
            &mut self,
            _operands: &carried::Flteq32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Feq64(&mut self, _operands: &carried::Feq64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneq64(
            &mut self,
            _operands: &carried::Fneq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flt64(&mut self, _operands: &carried::Flt64<'_>) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Flteq64(
            &mut self,
            _operands: &carried::Flteq64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FSelect32(
            &mut self,
            _operands: &carried::FSelect32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FSelect64(
            &mut self,
            _operands: &carried::FSelect64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromF64(
            &mut self,
            _operands: &carried::F32FromF64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromF32(
            &mut self,
            _operands: &carried::F64FromF32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX32S(
            &mut self,
            _operands: &carried::F32FromX32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX32U(
            &mut self,
            _operands: &carried::F32FromX32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX64S(
            &mut self,
            _operands: &carried::F32FromX64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F32FromX64U(
            &mut self,
            _operands: &carried::F32FromX64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX32S(
            &mut self,
            _operands: &carried::F64FromX32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX32U(
            &mut self,
            _operands: &carried::F64FromX32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX64S(
            &mut self,
            _operands: &carried::F64FromX64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_F64FromX64U(
            &mut self,
            _operands: &carried::F64FromX64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32S(
            &mut self,
            _operands: &carried::X32FromF32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32U(
            &mut self,
            _operands: &carried::X32FromF32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64S(
            &mut self,
            _operands: &carried::X32FromF64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64U(
            &mut self,
            _operands: &carried::X32FromF64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32S(
            &mut self,
            _operands: &carried::X64FromF32S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32U(
            &mut self,
            _operands: &carried::X64FromF32U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64S(
            &mut self,
            _operands: &carried::X64FromF64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64U(
            &mut self,
            _operands: &carried::X64FromF64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32SSat(
            &mut self,
            _operands: &carried::X32FromF32SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF32USat(
            &mut self,
            _operands: &carried::X32FromF32USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64SSat(
            &mut self,
            _operands: &carried::X32FromF64SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X32FromF64USat(
            &mut self,
            _operands: &carried::X32FromF64USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32SSat(
            &mut self,
            _operands: &carried::X64FromF32SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF32USat(
            &mut self,
            _operands: &carried::X64FromF32USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64SSat(
            &mut self,
            _operands: &carried::X64FromF64SSat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_X64FromF64USat(
            &mut self,
            _operands: &carried::X64FromF64USat<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FCopySign32(
            &mut self,
            _operands: &carried::FCopySign32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FCopySign64(
            &mut self,
            _operands: &carried::FCopySign64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fadd32(
            &mut self,
            _operands: &carried::Fadd32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsub32(
            &mut self,
            _operands: &carried::Fsub32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmul32(
            &mut self,
            _operands: &carried::Fmul32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fdiv32(
            &mut self,
            _operands: &carried::Fdiv32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmaximum32(
            &mut self,
            _operands: &carried::Fmaximum32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fminimum32(
            &mut self,
            _operands: &carried::Fminimum32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ftrunc32(
            &mut self,
            _operands: &carried::Ftrunc32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ffloor32(
            &mut self,
            _operands: &carried::Ffloor32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fceil32(
            &mut self,
            _operands: &carried::Fceil32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fnearest32(
            &mut self,
            _operands: &carried::Fnearest32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsqrt32(
            &mut self,
            _operands: &carried::Fsqrt32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneg32(
            &mut self,
            _operands: &carried::Fneg32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fabs32(
            &mut self,
            _operands: &carried::Fabs32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fadd64(
            &mut self,
            _operands: &carried::Fadd64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsub64(
            &mut self,
            _operands: &carried::Fsub64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmul64(
            &mut self,
            _operands: &carried::Fmul64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fdiv64(
            &mut self,
            _operands: &carried::Fdiv64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fmaximum64(
            &mut self,
            _operands: &carried::Fmaximum64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fminimum64(
            &mut self,
            _operands: &carried::Fminimum64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ftrunc64(
            &mut self,
            _operands: &carried::Ftrunc64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Ffloor64(
            &mut self,
            _operands: &carried::Ffloor64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fceil64(
            &mut self,
            _operands: &carried::Fceil64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fnearest64(
            &mut self,
            _operands: &carried::Fnearest64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fsqrt64(
            &mut self,
            _operands: &carried::Fsqrt64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fneg64(
            &mut self,
            _operands: &carried::Fneg64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Fabs64(
            &mut self,
            _operands: &carried::Fabs64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Vconst128(
            &mut self,
            _operands: &carried::Vconst128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad8x8SZ(
            &mut self,
            _operands: &carried::VLoad8x8SZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad8x8UZ(
            &mut self,
            _operands: &carried::VLoad8x8UZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad16x4LeSZ(
            &mut self,
            _operands: &carried::VLoad16x4LeSZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad16x4LeUZ(
            &mut self,
            _operands: &carried::VLoad16x4LeUZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad32x2LeSZ(
            &mut self,
            _operands: &carried::VLoad32x2LeSZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VLoad32x2LeUZ(
            &mut self,
            _operands: &carried::VLoad32x2LeUZ<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV8x16(
            &mut self,
            _operands: &carried::XExtractV8x16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV16x8(
            &mut self,
            _operands: &carried::XExtractV16x8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV32x4(
            &mut self,
            _operands: &carried::XExtractV32x4<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XExtractV64x2(
            &mut self,
            _operands: &carried::XExtractV64x2<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FExtractV32x4(
            &mut self,
            _operands: &carried::FExtractV32x4<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FExtractV64x2(
            &mut self,
            _operands: &carried::FExtractV64x2<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX8(
            &mut self,
            _operands: &carried::VInsertX8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX16(
            &mut self,
            _operands: &carried::VInsertX16<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX32(
            &mut self,
            _operands: &carried::VInsertX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertX64(
            &mut self,
            _operands: &carried::VInsertX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertF32(
            &mut self,
            _operands: &carried::VInsertF32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VInsertF64(
            &mut self,
            _operands: &carried::VInsertF64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VShuffle(
            &mut self,
            _operands: &carried::VShuffle<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xadd128(
            &mut self,
            _operands: &carried::Xadd128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xsub128(
            &mut self,
            _operands: &carried::Xsub128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xwidemul64S(
            &mut self,
            _operands: &carried::Xwidemul64S<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_Xwidemul64U(
            &mut self,
            _operands: &carried::Xwidemul64U<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI8(
            &mut self,
            _operands: &carried::AtomicLoadI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI16Little(
            &mut self,
            _operands: &carried::AtomicLoadI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI16Big(
            &mut self,
            _operands: &carried::AtomicLoadI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI32Little(
            &mut self,
            _operands: &carried::AtomicLoadI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI32Big(
            &mut self,
            _operands: &carried::AtomicLoadI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI64Little(
            &mut self,
            _operands: &carried::AtomicLoadI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicLoadI64Big(
            &mut self,
            _operands: &carried::AtomicLoadI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI8(
            &mut self,
            _operands: &carried::AtomicStoreI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI16Little(
            &mut self,
            _operands: &carried::AtomicStoreI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI16Big(
            &mut self,
            _operands: &carried::AtomicStoreI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI32Little(
            &mut self,
            _operands: &carried::AtomicStoreI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI32Big(
            &mut self,
            _operands: &carried::AtomicStoreI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI64Little(
            &mut self,
            _operands: &carried::AtomicStoreI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicStoreI64Big(
            &mut self,
            _operands: &carried::AtomicStoreI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI8(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI8(
            &mut self,
            _operands: &carried::AtomicAddI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI16Little(
            &mut self,
            _operands: &carried::AtomicAddI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI16Big(
            &mut self,
            _operands: &carried::AtomicAddI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI32Little(
            &mut self,
            _operands: &carried::AtomicAddI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI32Big(
            &mut self,
            _operands: &carried::AtomicAddI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI64Little(
            &mut self,
            _operands: &carried::AtomicAddI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAddI64Big(
            &mut self,
            _operands: &carried::AtomicAddI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI8(
            &mut self,
            _operands: &carried::AtomicSubI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI16Little(
            &mut self,
            _operands: &carried::AtomicSubI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI16Big(
            &mut self,
            _operands: &carried::AtomicSubI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI32Little(
            &mut self,
            _operands: &carried::AtomicSubI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI32Big(
            &mut self,
            _operands: &carried::AtomicSubI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI64Little(
            &mut self,
            _operands: &carried::AtomicSubI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSubI64Big(
            &mut self,
            _operands: &carried::AtomicSubI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI8(
            &mut self,
            _operands: &carried::AtomicAndI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI16Little(
            &mut self,
            _operands: &carried::AtomicAndI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI16Big(
            &mut self,
            _operands: &carried::AtomicAndI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI32Little(
            &mut self,
            _operands: &carried::AtomicAndI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI32Big(
            &mut self,
            _operands: &carried::AtomicAndI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI64Little(
            &mut self,
            _operands: &carried::AtomicAndI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicAndI64Big(
            &mut self,
            _operands: &carried::AtomicAndI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI8(
            &mut self,
            _operands: &carried::AtomicNandI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI16Little(
            &mut self,
            _operands: &carried::AtomicNandI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI16Big(
            &mut self,
            _operands: &carried::AtomicNandI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI32Little(
            &mut self,
            _operands: &carried::AtomicNandI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI32Big(
            &mut self,
            _operands: &carried::AtomicNandI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI64Little(
            &mut self,
            _operands: &carried::AtomicNandI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicNandI64Big(
            &mut self,
            _operands: &carried::AtomicNandI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI8(
            &mut self,
            _operands: &carried::AtomicOrI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI16Little(
            &mut self,
            _operands: &carried::AtomicOrI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI16Big(
            &mut self,
            _operands: &carried::AtomicOrI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI32Little(
            &mut self,
            _operands: &carried::AtomicOrI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI32Big(
            &mut self,
            _operands: &carried::AtomicOrI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI64Little(
            &mut self,
            _operands: &carried::AtomicOrI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicOrI64Big(
            &mut self,
            _operands: &carried::AtomicOrI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI8(
            &mut self,
            _operands: &carried::AtomicXorI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI16Little(
            &mut self,
            _operands: &carried::AtomicXorI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI16Big(
            &mut self,
            _operands: &carried::AtomicXorI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI32Little(
            &mut self,
            _operands: &carried::AtomicXorI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI32Big(
            &mut self,
            _operands: &carried::AtomicXorI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI64Little(
            &mut self,
            _operands: &carried::AtomicXorI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicXorI64Big(
            &mut self,
            _operands: &carried::AtomicXorI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI8(
            &mut self,
            _operands: &carried::AtomicExchangeI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI16Little(
            &mut self,
            _operands: &carried::AtomicExchangeI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI16Big(
            &mut self,
            _operands: &carried::AtomicExchangeI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI32Little(
            &mut self,
            _operands: &carried::AtomicExchangeI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI32Big(
            &mut self,
            _operands: &carried::AtomicExchangeI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI64Little(
            &mut self,
            _operands: &carried::AtomicExchangeI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicExchangeI64Big(
            &mut self,
            _operands: &carried::AtomicExchangeI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI8(
            &mut self,
            _operands: &carried::AtomicSignedMinI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI16Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI16Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI32Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI32Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI64Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMinI64Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI8(
            &mut self,
            _operands: &carried::AtomicSignedMaxI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI8(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI8(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI16Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI16Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI32Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI32Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI64Little<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI64Big<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_AtomicFence(
            &mut self,
            _operands: &carried::AtomicFence<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X128(
            &mut self,
            _operands: &carried::VectorSplat8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX128(
            &mut self,
            _operands: &carried::VectorLoadX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX128(
            &mut self,
            _operands: &carried::VectorStoreX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X128(
            &mut self,
            _operands: &carried::VectorCompareEq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX128(
            &mut self,
            _operands: &carried::VectorAndX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX128(
            &mut self,
            _operands: &carried::VectorOrX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X128(
            &mut self,
            _operands: &carried::VectorBitmask8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X128(
            &mut self,
            _operands: &carried::VectorSwizzle8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X128(
            &mut self,
            _operands: &carried::VectorShiftLeft8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X128(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X128(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X128(
            &mut self,
            _operands: &carried::VectorShuffle8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareSlt8X128(
            &mut self,
            _operands: &carried::VectorCompareSlt8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareSlteq8X128(
            &mut self,
            _operands: &carried::VectorCompareSlteq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareUlt8X128(
            &mut self,
            _operands: &carried::VectorCompareUlt8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareUlteq8X128(
            &mut self,
            _operands: &carried::VectorCompareUlteq8X128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X256(
            &mut self,
            _operands: &carried::VectorSplat8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX256(
            &mut self,
            _operands: &carried::VectorLoadX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX256(
            &mut self,
            _operands: &carried::VectorStoreX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X256(
            &mut self,
            _operands: &carried::VectorCompareEq8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX256(
            &mut self,
            _operands: &carried::VectorAndX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX256(
            &mut self,
            _operands: &carried::VectorOrX256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X256(
            &mut self,
            _operands: &carried::VectorBitmask8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X256(
            &mut self,
            _operands: &carried::VectorSwizzle8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X256(
            &mut self,
            _operands: &carried::VectorShiftLeft8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X256(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X256(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X256(
            &mut self,
            _operands: &carried::VectorShuffle8X256<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSplat8X512(
            &mut self,
            _operands: &carried::VectorSplat8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorLoadX512(
            &mut self,
            _operands: &carried::VectorLoadX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorStoreX512(
            &mut self,
            _operands: &carried::VectorStoreX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorCompareEq8X512(
            &mut self,
            _operands: &carried::VectorCompareEq8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorAndX512(
            &mut self,
            _operands: &carried::VectorAndX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorOrX512(
            &mut self,
            _operands: &carried::VectorOrX512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorBitmask8X512(
            &mut self,
            _operands: &carried::VectorBitmask8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorSwizzle8X512(
            &mut self,
            _operands: &carried::VectorSwizzle8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftLeft8X512(
            &mut self,
            _operands: &carried::VectorShiftLeft8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X512(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X512(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorShuffle8X512(
            &mut self,
            _operands: &carried::VectorShuffle8X512<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32O64(
            &mut self,
            _operands: &carried::XLoad8U32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32O64(
            &mut self,
            _operands: &carried::XLoad8S32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32O64(
            &mut self,
            _operands: &carried::XLoad16LeU32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32O64(
            &mut self,
            _operands: &carried::XLoad16LeS32O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeO64(
            &mut self,
            _operands: &carried::XLoad32LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeO64(
            &mut self,
            _operands: &carried::XLoad64LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8O64(
            &mut self,
            _operands: &carried::XStore8O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeO64(
            &mut self,
            _operands: &carried::XStore16LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeO64(
            &mut self,
            _operands: &carried::XStore32LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeO64(
            &mut self,
            _operands: &carried::XStore64LeO64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32G64(
            &mut self,
            _operands: &carried::XLoad8U32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32G64(
            &mut self,
            _operands: &carried::XLoad8S32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32G64(
            &mut self,
            _operands: &carried::XLoad16LeU32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32G64(
            &mut self,
            _operands: &carried::XLoad16LeS32G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeG64(
            &mut self,
            _operands: &carried::XLoad32LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeG64(
            &mut self,
            _operands: &carried::XLoad64LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8G64(
            &mut self,
            _operands: &carried::XStore8G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeG64(
            &mut self,
            _operands: &carried::XStore16LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeG64(
            &mut self,
            _operands: &carried::XStore32LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeG64(
            &mut self,
            _operands: &carried::XStore64LeG64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64O32(
            &mut self,
            _operands: &carried::XLoad32LeS64O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64Z(
            &mut self,
            _operands: &carried::XLoad32LeS64Z<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G32(
            &mut self,
            _operands: &carried::XLoad32LeS64G32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G32Bne(
            &mut self,
            _operands: &carried::XLoad32LeS64G32Bne<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64O64(
            &mut self,
            _operands: &carried::XLoad32LeS64O64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64G64(
            &mut self,
            _operands: &carried::XLoad32LeS64G64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32BeS64O32(
            &mut self,
            _operands: &carried::XLoad32BeS64O32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_VectorXorX128(
            &mut self,
            _operands: &carried::VectorXorX128<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32X32(
            &mut self,
            _operands: &carried::XLoad8U32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32X32(
            &mut self,
            _operands: &carried::XLoad8S32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32X32(
            &mut self,
            _operands: &carried::XLoad16LeU32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32X32(
            &mut self,
            _operands: &carried::XLoad16LeS32X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeX32(
            &mut self,
            _operands: &carried::XLoad32LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeX32(
            &mut self,
            _operands: &carried::XLoad64LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64X32(
            &mut self,
            _operands: &carried::XLoad32LeS64X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8X32(
            &mut self,
            _operands: &carried::XStore8X32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeX32(
            &mut self,
            _operands: &carried::XStore16LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeX32(
            &mut self,
            _operands: &carried::XStore32LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeX32(
            &mut self,
            _operands: &carried::XStore64LeX32<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8U32X64(
            &mut self,
            _operands: &carried::XLoad8U32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad8S32X64(
            &mut self,
            _operands: &carried::XLoad8S32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeU32X64(
            &mut self,
            _operands: &carried::XLoad16LeU32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad16LeS32X64(
            &mut self,
            _operands: &carried::XLoad16LeS32X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeX64(
            &mut self,
            _operands: &carried::XLoad32LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad64LeX64(
            &mut self,
            _operands: &carried::XLoad64LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XLoad32LeS64X64(
            &mut self,
            _operands: &carried::XLoad32LeS64X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore8X64(
            &mut self,
            _operands: &carried::XStore8X64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore16LeX64(
            &mut self,
            _operands: &carried::XStore16LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore32LeX64(
            &mut self,
            _operands: &carried::XStore32LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_XStore64LeX64(
            &mut self,
            _operands: &carried::XStore64LeX64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy(
            &mut self,
            _operands: &carried::MemoryCopy<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryMove(
            &mut self,
            _operands: &carried::MemoryMove<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemorySet(
            &mut self,
            _operands: &carried::MemorySet<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCompare(
            &mut self,
            _operands: &carried::MemoryCompare<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy8(
            &mut self,
            _operands: &carried::MemoryCopy8<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_MemoryCopy64(
            &mut self,
            _operands: &carried::MemoryCopy64<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_DataAddress(
            &mut self,
            _operands: &carried::DataAddress<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn emit_FunctionAddress(
            &mut self,
            _operands: &carried::FunctionAddress<'_>,
        ) -> Result<()> {
            self.reached.push(Reached {
                operands: String::new(),
                row: Opcode::Nop,
            });
            Ok(())
        }

        #[inline]
        fn select(
            &self,
            _selecting: Selecting<'_, '_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn finish(
            &self,
            _finishing: Finishing<'_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn open(&mut self, _record: u32) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn close(&mut self) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
            Ok(())
        }
    }

    impl Emitter for Refusing {
        type Emit = ();

        const REGISTERS: usize = 0;

        #[inline]
        fn emit_Nop(&mut self, _operands: &carried::Nop<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Ret(&mut self, _operands: &carried::Ret<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Call(&mut self, _operands: &carried::Call<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Call1(&mut self, _operands: &carried::Call1<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Call2(&mut self, _operands: &carried::Call2<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Call3(&mut self, _operands: &carried::Call3<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Call4(&mut self, _operands: &carried::Call4<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_CallIndirect(
            &mut self,
            _operands: &carried::CallIndirect<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Jump(&mut self, _operands: &carried::Jump<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIf(&mut self, _operands: &carried::BrIf<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfNot(
            &mut self,
            _operands: &carried::BrIfNot<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq32(
            &mut self,
            _operands: &carried::BrIfXeq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq32(
            &mut self,
            _operands: &carried::BrIfXneq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt32(
            &mut self,
            _operands: &carried::BrIfXslt32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq32(
            &mut self,
            _operands: &carried::BrIfXslteq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult32(
            &mut self,
            _operands: &carried::BrIfXult32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq32(
            &mut self,
            _operands: &carried::BrIfXulteq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq64(
            &mut self,
            _operands: &carried::BrIfXeq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq64(
            &mut self,
            _operands: &carried::BrIfXneq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt64(
            &mut self,
            _operands: &carried::BrIfXslt64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq64(
            &mut self,
            _operands: &carried::BrIfXslteq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult64(
            &mut self,
            _operands: &carried::BrIfXult64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq64(
            &mut self,
            _operands: &carried::BrIfXulteq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq32I8(
            &mut self,
            _operands: &carried::BrIfXeq32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq32I32(
            &mut self,
            _operands: &carried::BrIfXeq32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq32I8(
            &mut self,
            _operands: &carried::BrIfXneq32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq32I32(
            &mut self,
            _operands: &carried::BrIfXneq32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt32I8(
            &mut self,
            _operands: &carried::BrIfXslt32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt32I32(
            &mut self,
            _operands: &carried::BrIfXslt32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgt32I8(
            &mut self,
            _operands: &carried::BrIfXsgt32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgt32I32(
            &mut self,
            _operands: &carried::BrIfXsgt32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq32I8(
            &mut self,
            _operands: &carried::BrIfXslteq32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq32I32(
            &mut self,
            _operands: &carried::BrIfXslteq32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgteq32I8(
            &mut self,
            _operands: &carried::BrIfXsgteq32I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgteq32I32(
            &mut self,
            _operands: &carried::BrIfXsgteq32I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult32U8(
            &mut self,
            _operands: &carried::BrIfXult32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult32U32(
            &mut self,
            _operands: &carried::BrIfXult32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq32U8(
            &mut self,
            _operands: &carried::BrIfXulteq32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq32U32(
            &mut self,
            _operands: &carried::BrIfXulteq32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugt32U8(
            &mut self,
            _operands: &carried::BrIfXugt32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugt32U32(
            &mut self,
            _operands: &carried::BrIfXugt32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugteq32U8(
            &mut self,
            _operands: &carried::BrIfXugteq32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugteq32U32(
            &mut self,
            _operands: &carried::BrIfXugteq32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq64I8(
            &mut self,
            _operands: &carried::BrIfXeq64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXeq64I32(
            &mut self,
            _operands: &carried::BrIfXeq64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq64I8(
            &mut self,
            _operands: &carried::BrIfXneq64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXneq64I32(
            &mut self,
            _operands: &carried::BrIfXneq64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt64I8(
            &mut self,
            _operands: &carried::BrIfXslt64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslt64I32(
            &mut self,
            _operands: &carried::BrIfXslt64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgt64I8(
            &mut self,
            _operands: &carried::BrIfXsgt64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgt64I32(
            &mut self,
            _operands: &carried::BrIfXsgt64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq64I8(
            &mut self,
            _operands: &carried::BrIfXslteq64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXslteq64I32(
            &mut self,
            _operands: &carried::BrIfXslteq64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgteq64I8(
            &mut self,
            _operands: &carried::BrIfXsgteq64I8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXsgteq64I32(
            &mut self,
            _operands: &carried::BrIfXsgteq64I32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult64U8(
            &mut self,
            _operands: &carried::BrIfXult64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXult64U32(
            &mut self,
            _operands: &carried::BrIfXult64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq64U8(
            &mut self,
            _operands: &carried::BrIfXulteq64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXulteq64U32(
            &mut self,
            _operands: &carried::BrIfXulteq64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugt64U8(
            &mut self,
            _operands: &carried::BrIfXugt64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugt64U32(
            &mut self,
            _operands: &carried::BrIfXugt64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugteq64U8(
            &mut self,
            _operands: &carried::BrIfXugteq64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrIfXugteq64U32(
            &mut self,
            _operands: &carried::BrIfXugteq64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BrTable32(
            &mut self,
            _operands: &carried::BrTable32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmov(&mut self, _operands: &carried::Xmov<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xzero(&mut self, _operands: &carried::Xzero<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xone(&mut self, _operands: &carried::Xone<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xconst8(
            &mut self,
            _operands: &carried::Xconst8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xconst16(
            &mut self,
            _operands: &carried::Xconst16<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xconst32(
            &mut self,
            _operands: &carried::Xconst32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xconst64(
            &mut self,
            _operands: &carried::Xconst64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd32(
            &mut self,
            _operands: &carried::Xadd32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd32U8(
            &mut self,
            _operands: &carried::Xadd32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd32U32(
            &mut self,
            _operands: &carried::Xadd32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd64(
            &mut self,
            _operands: &carried::Xadd64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd64U8(
            &mut self,
            _operands: &carried::Xadd64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd64U32(
            &mut self,
            _operands: &carried::Xadd64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmadd32(
            &mut self,
            _operands: &carried::Xmadd32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmadd64(
            &mut self,
            _operands: &carried::Xmadd64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub32(
            &mut self,
            _operands: &carried::Xsub32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub32U8(
            &mut self,
            _operands: &carried::Xsub32U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub32U32(
            &mut self,
            _operands: &carried::Xsub32U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub64(
            &mut self,
            _operands: &carried::Xsub64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub64U8(
            &mut self,
            _operands: &carried::Xsub64U8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub64U32(
            &mut self,
            _operands: &carried::Xsub64U32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XMul32(
            &mut self,
            _operands: &carried::XMul32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmul32S8(
            &mut self,
            _operands: &carried::Xmul32S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmul32S32(
            &mut self,
            _operands: &carried::Xmul32S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XMul64(
            &mut self,
            _operands: &carried::XMul64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmul64S8(
            &mut self,
            _operands: &carried::Xmul64S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmul64S32(
            &mut self,
            _operands: &carried::Xmul64S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xctz32(
            &mut self,
            _operands: &carried::Xctz32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xctz64(
            &mut self,
            _operands: &carried::Xctz64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xclz32(
            &mut self,
            _operands: &carried::Xclz32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xclz64(
            &mut self,
            _operands: &carried::Xclz64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xpopcnt32(
            &mut self,
            _operands: &carried::Xpopcnt32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xpopcnt64(
            &mut self,
            _operands: &carried::Xpopcnt64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xrotl32(
            &mut self,
            _operands: &carried::Xrotl32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xrotl64(
            &mut self,
            _operands: &carried::Xrotl64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xrotr32(
            &mut self,
            _operands: &carried::Xrotr32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xrotr64(
            &mut self,
            _operands: &carried::Xrotr64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshl32(
            &mut self,
            _operands: &carried::Xshl32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr32S(
            &mut self,
            _operands: &carried::Xshr32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr32U(
            &mut self,
            _operands: &carried::Xshr32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshl64(
            &mut self,
            _operands: &carried::Xshl64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr64S(
            &mut self,
            _operands: &carried::Xshr64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr64U(
            &mut self,
            _operands: &carried::Xshr64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshl32U6(
            &mut self,
            _operands: &carried::Xshl32U6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr32SU6(
            &mut self,
            _operands: &carried::Xshr32SU6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr32UU6(
            &mut self,
            _operands: &carried::Xshr32UU6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshl64U6(
            &mut self,
            _operands: &carried::Xshl64U6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr64SU6(
            &mut self,
            _operands: &carried::Xshr64SU6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xshr64UU6(
            &mut self,
            _operands: &carried::Xshr64UU6<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xneg32(
            &mut self,
            _operands: &carried::Xneg32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xneg64(
            &mut self,
            _operands: &carried::Xneg64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xeq64(&mut self, _operands: &carried::Xeq64<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xneq64(
            &mut self,
            _operands: &carried::Xneq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xslt64(
            &mut self,
            _operands: &carried::Xslt64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xslteq64(
            &mut self,
            _operands: &carried::Xslteq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xult64(
            &mut self,
            _operands: &carried::Xult64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xulteq64(
            &mut self,
            _operands: &carried::Xulteq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xeq32(&mut self, _operands: &carried::Xeq32<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xneq32(
            &mut self,
            _operands: &carried::Xneq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xslt32(
            &mut self,
            _operands: &carried::Xslt32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xslteq32(
            &mut self,
            _operands: &carried::Xslteq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xult32(
            &mut self,
            _operands: &carried::Xult32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xulteq32(
            &mut self,
            _operands: &carried::Xulteq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32O32(
            &mut self,
            _operands: &carried::XLoad8U32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32O32(
            &mut self,
            _operands: &carried::XLoad8S32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32O32(
            &mut self,
            _operands: &carried::XLoad16LeU32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32O32(
            &mut self,
            _operands: &carried::XLoad16LeS32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeO32(
            &mut self,
            _operands: &carried::XLoad32LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeO32(
            &mut self,
            _operands: &carried::XLoad64LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8O32(
            &mut self,
            _operands: &carried::XStore8O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeO32(
            &mut self,
            _operands: &carried::XStore16LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeO32(
            &mut self,
            _operands: &carried::XStore32LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeO32(
            &mut self,
            _operands: &carried::XStore64LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32Z(
            &mut self,
            _operands: &carried::XLoad8U32Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32Z(
            &mut self,
            _operands: &carried::XLoad8S32Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32Z(
            &mut self,
            _operands: &carried::XLoad16LeU32Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32Z(
            &mut self,
            _operands: &carried::XLoad16LeS32Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeZ(
            &mut self,
            _operands: &carried::XLoad32LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeZ(
            &mut self,
            _operands: &carried::XLoad64LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8Z(
            &mut self,
            _operands: &carried::XStore8Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeZ(
            &mut self,
            _operands: &carried::XStore16LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeZ(
            &mut self,
            _operands: &carried::XStore32LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeZ(
            &mut self,
            _operands: &carried::XStore64LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32G32(
            &mut self,
            _operands: &carried::XLoad8U32G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32G32(
            &mut self,
            _operands: &carried::XLoad8S32G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32G32(
            &mut self,
            _operands: &carried::XLoad16LeU32G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32G32(
            &mut self,
            _operands: &carried::XLoad16LeS32G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeG32(
            &mut self,
            _operands: &carried::XLoad32LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeG32(
            &mut self,
            _operands: &carried::XLoad64LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8G32(
            &mut self,
            _operands: &carried::XStore8G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeG32(
            &mut self,
            _operands: &carried::XStore16LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeG32(
            &mut self,
            _operands: &carried::XStore32LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeG32(
            &mut self,
            _operands: &carried::XStore64LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32G32Bne(
            &mut self,
            _operands: &carried::XLoad8U32G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32G32Bne(
            &mut self,
            _operands: &carried::XLoad8S32G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32G32Bne(
            &mut self,
            _operands: &carried::XLoad16LeU32G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32G32Bne(
            &mut self,
            _operands: &carried::XLoad16LeS32G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeG32Bne(
            &mut self,
            _operands: &carried::XLoad32LeG32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeG32Bne(
            &mut self,
            _operands: &carried::XLoad64LeG32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8G32Bne(
            &mut self,
            _operands: &carried::XStore8G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeG32Bne(
            &mut self,
            _operands: &carried::XStore16LeG32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeG32Bne(
            &mut self,
            _operands: &carried::XStore32LeG32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeG32Bne(
            &mut self,
            _operands: &carried::XStore64LeG32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_PushFrame(
            &mut self,
            _operands: &carried::PushFrame<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_PopFrame(
            &mut self,
            _operands: &carried::PopFrame<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_PushFrameSave(
            &mut self,
            _operands: &carried::PushFrameSave<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_PopFrameRestore(
            &mut self,
            _operands: &carried::PopFrameRestore<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_StackAlloc32(
            &mut self,
            _operands: &carried::StackAlloc32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_StackFree32(
            &mut self,
            _operands: &carried::StackFree32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Zext8(&mut self, _operands: &carried::Zext8<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Zext16(
            &mut self,
            _operands: &carried::Zext16<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Zext32(
            &mut self,
            _operands: &carried::Zext32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Sext8(&mut self, _operands: &carried::Sext8<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Sext16(
            &mut self,
            _operands: &carried::Sext16<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Sext32(
            &mut self,
            _operands: &carried::Sext32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XAbs32(
            &mut self,
            _operands: &carried::XAbs32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XAbs64(
            &mut self,
            _operands: &carried::XAbs64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XDiv32S(
            &mut self,
            _operands: &carried::XDiv32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XDiv64S(
            &mut self,
            _operands: &carried::XDiv64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XDiv32U(
            &mut self,
            _operands: &carried::XDiv32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XDiv64U(
            &mut self,
            _operands: &carried::XDiv64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XRem32S(
            &mut self,
            _operands: &carried::XRem32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XRem64S(
            &mut self,
            _operands: &carried::XRem64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XRem32U(
            &mut self,
            _operands: &carried::XRem32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XRem64U(
            &mut self,
            _operands: &carried::XRem64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBand32(
            &mut self,
            _operands: &carried::XBand32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xband32S8(
            &mut self,
            _operands: &carried::Xband32S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xband32S32(
            &mut self,
            _operands: &carried::Xband32S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBand64(
            &mut self,
            _operands: &carried::XBand64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xband64S8(
            &mut self,
            _operands: &carried::Xband64S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xband64S32(
            &mut self,
            _operands: &carried::Xband64S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBor32(
            &mut self,
            _operands: &carried::XBor32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbor32S8(
            &mut self,
            _operands: &carried::Xbor32S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbor32S32(
            &mut self,
            _operands: &carried::Xbor32S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBor64(
            &mut self,
            _operands: &carried::XBor64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbor64S8(
            &mut self,
            _operands: &carried::Xbor64S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbor64S32(
            &mut self,
            _operands: &carried::Xbor64S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBxor32(
            &mut self,
            _operands: &carried::XBxor32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbxor32S8(
            &mut self,
            _operands: &carried::Xbxor32S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbxor32S32(
            &mut self,
            _operands: &carried::Xbxor32S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBxor64(
            &mut self,
            _operands: &carried::XBxor64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbxor64S8(
            &mut self,
            _operands: &carried::Xbxor64S8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbxor64S32(
            &mut self,
            _operands: &carried::Xbxor64S32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBnot32(
            &mut self,
            _operands: &carried::XBnot32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XBnot64(
            &mut self,
            _operands: &carried::XBnot64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmin32U(
            &mut self,
            _operands: &carried::Xmin32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmin32S(
            &mut self,
            _operands: &carried::Xmin32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmax32U(
            &mut self,
            _operands: &carried::Xmax32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmax32S(
            &mut self,
            _operands: &carried::Xmax32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmin64U(
            &mut self,
            _operands: &carried::Xmin64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmin64S(
            &mut self,
            _operands: &carried::Xmin64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmax64U(
            &mut self,
            _operands: &carried::Xmax64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xmax64S(
            &mut self,
            _operands: &carried::Xmax64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XSelect32(
            &mut self,
            _operands: &carried::XSelect32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XSelect64(
            &mut self,
            _operands: &carried::XSelect64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Trap(&mut self, _operands: &carried::Trap<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_CallIndirectHost(
            &mut self,
            _operands: &carried::CallIndirectHost<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xpcadd(
            &mut self,
            _operands: &carried::Xpcadd<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XmovFp(
            &mut self,
            _operands: &carried::XmovFp<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XmovLr(
            &mut self,
            _operands: &carried::XmovLr<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Bswap32(
            &mut self,
            _operands: &carried::Bswap32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Bswap64(
            &mut self,
            _operands: &carried::Bswap64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd32UoverflowTrap(
            &mut self,
            _operands: &carried::Xadd32UoverflowTrap<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd64UoverflowTrap(
            &mut self,
            _operands: &carried::Xadd64UoverflowTrap<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XMulHi64S(
            &mut self,
            _operands: &carried::XMulHi64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XMulHi64U(
            &mut self,
            _operands: &carried::XMulHi64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbmask32(
            &mut self,
            _operands: &carried::Xbmask32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xbmask64(
            &mut self,
            _operands: &carried::Xbmask64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16BeU32O32(
            &mut self,
            _operands: &carried::XLoad16BeU32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16BeS32O32(
            &mut self,
            _operands: &carried::XLoad16BeS32O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32BeO32(
            &mut self,
            _operands: &carried::XLoad32BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64BeO32(
            &mut self,
            _operands: &carried::XLoad64BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16BeO32(
            &mut self,
            _operands: &carried::XStore16BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32BeO32(
            &mut self,
            _operands: &carried::XStore32BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64BeO32(
            &mut self,
            _operands: &carried::XStore64BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload32BeO32(
            &mut self,
            _operands: &carried::Fload32BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload64BeO32(
            &mut self,
            _operands: &carried::Fload64BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore32BeO32(
            &mut self,
            _operands: &carried::Fstore32BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore64BeO32(
            &mut self,
            _operands: &carried::Fstore64BeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload32LeO32(
            &mut self,
            _operands: &carried::Fload32LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload64LeO32(
            &mut self,
            _operands: &carried::Fload64LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore32LeO32(
            &mut self,
            _operands: &carried::Fstore32LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore64LeO32(
            &mut self,
            _operands: &carried::Fstore64LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload32LeZ(
            &mut self,
            _operands: &carried::Fload32LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload64LeZ(
            &mut self,
            _operands: &carried::Fload64LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore32LeZ(
            &mut self,
            _operands: &carried::Fstore32LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore64LeZ(
            &mut self,
            _operands: &carried::Fstore64LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload32LeG32(
            &mut self,
            _operands: &carried::Fload32LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fload64LeG32(
            &mut self,
            _operands: &carried::Fload64LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore32LeG32(
            &mut self,
            _operands: &carried::Fstore32LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fstore64LeG32(
            &mut self,
            _operands: &carried::Fstore64LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad128O32(
            &mut self,
            _operands: &carried::VLoad128O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Vstore128LeO32(
            &mut self,
            _operands: &carried::Vstore128LeO32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad128Z(
            &mut self,
            _operands: &carried::VLoad128Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Vstore128LeZ(
            &mut self,
            _operands: &carried::Vstore128LeZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad128G32(
            &mut self,
            _operands: &carried::VLoad128G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Vstore128LeG32(
            &mut self,
            _operands: &carried::Vstore128LeG32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fmov(&mut self, _operands: &carried::Fmov<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Vmov(&mut self, _operands: &carried::Vmov<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BitcastIntFromFloat32(
            &mut self,
            _operands: &carried::BitcastIntFromFloat32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BitcastIntFromFloat64(
            &mut self,
            _operands: &carried::BitcastIntFromFloat64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BitcastFloatFromInt32(
            &mut self,
            _operands: &carried::BitcastFloatFromInt32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_BitcastFloatFromInt64(
            &mut self,
            _operands: &carried::BitcastFloatFromInt64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FConst32(
            &mut self,
            _operands: &carried::FConst32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FConst64(
            &mut self,
            _operands: &carried::FConst64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Feq32(&mut self, _operands: &carried::Feq32<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fneq32(
            &mut self,
            _operands: &carried::Fneq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Flt32(&mut self, _operands: &carried::Flt32<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Flteq32(
            &mut self,
            _operands: &carried::Flteq32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Feq64(&mut self, _operands: &carried::Feq64<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fneq64(
            &mut self,
            _operands: &carried::Fneq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Flt64(&mut self, _operands: &carried::Flt64<'_>) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Flteq64(
            &mut self,
            _operands: &carried::Flteq64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FSelect32(
            &mut self,
            _operands: &carried::FSelect32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FSelect64(
            &mut self,
            _operands: &carried::FSelect64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F32FromF64(
            &mut self,
            _operands: &carried::F32FromF64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F64FromF32(
            &mut self,
            _operands: &carried::F64FromF32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F32FromX32S(
            &mut self,
            _operands: &carried::F32FromX32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F32FromX32U(
            &mut self,
            _operands: &carried::F32FromX32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F32FromX64S(
            &mut self,
            _operands: &carried::F32FromX64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F32FromX64U(
            &mut self,
            _operands: &carried::F32FromX64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F64FromX32S(
            &mut self,
            _operands: &carried::F64FromX32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F64FromX32U(
            &mut self,
            _operands: &carried::F64FromX32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F64FromX64S(
            &mut self,
            _operands: &carried::F64FromX64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_F64FromX64U(
            &mut self,
            _operands: &carried::F64FromX64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF32S(
            &mut self,
            _operands: &carried::X32FromF32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF32U(
            &mut self,
            _operands: &carried::X32FromF32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF64S(
            &mut self,
            _operands: &carried::X32FromF64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF64U(
            &mut self,
            _operands: &carried::X32FromF64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF32S(
            &mut self,
            _operands: &carried::X64FromF32S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF32U(
            &mut self,
            _operands: &carried::X64FromF32U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF64S(
            &mut self,
            _operands: &carried::X64FromF64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF64U(
            &mut self,
            _operands: &carried::X64FromF64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF32SSat(
            &mut self,
            _operands: &carried::X32FromF32SSat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF32USat(
            &mut self,
            _operands: &carried::X32FromF32USat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF64SSat(
            &mut self,
            _operands: &carried::X32FromF64SSat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X32FromF64USat(
            &mut self,
            _operands: &carried::X32FromF64USat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF32SSat(
            &mut self,
            _operands: &carried::X64FromF32SSat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF32USat(
            &mut self,
            _operands: &carried::X64FromF32USat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF64SSat(
            &mut self,
            _operands: &carried::X64FromF64SSat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_X64FromF64USat(
            &mut self,
            _operands: &carried::X64FromF64USat<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FCopySign32(
            &mut self,
            _operands: &carried::FCopySign32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FCopySign64(
            &mut self,
            _operands: &carried::FCopySign64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fadd32(
            &mut self,
            _operands: &carried::Fadd32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fsub32(
            &mut self,
            _operands: &carried::Fsub32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fmul32(
            &mut self,
            _operands: &carried::Fmul32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fdiv32(
            &mut self,
            _operands: &carried::Fdiv32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fmaximum32(
            &mut self,
            _operands: &carried::Fmaximum32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fminimum32(
            &mut self,
            _operands: &carried::Fminimum32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Ftrunc32(
            &mut self,
            _operands: &carried::Ftrunc32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Ffloor32(
            &mut self,
            _operands: &carried::Ffloor32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fceil32(
            &mut self,
            _operands: &carried::Fceil32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fnearest32(
            &mut self,
            _operands: &carried::Fnearest32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fsqrt32(
            &mut self,
            _operands: &carried::Fsqrt32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fneg32(
            &mut self,
            _operands: &carried::Fneg32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fabs32(
            &mut self,
            _operands: &carried::Fabs32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fadd64(
            &mut self,
            _operands: &carried::Fadd64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fsub64(
            &mut self,
            _operands: &carried::Fsub64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fmul64(
            &mut self,
            _operands: &carried::Fmul64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fdiv64(
            &mut self,
            _operands: &carried::Fdiv64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fmaximum64(
            &mut self,
            _operands: &carried::Fmaximum64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fminimum64(
            &mut self,
            _operands: &carried::Fminimum64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Ftrunc64(
            &mut self,
            _operands: &carried::Ftrunc64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Ffloor64(
            &mut self,
            _operands: &carried::Ffloor64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fceil64(
            &mut self,
            _operands: &carried::Fceil64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fnearest64(
            &mut self,
            _operands: &carried::Fnearest64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fsqrt64(
            &mut self,
            _operands: &carried::Fsqrt64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fneg64(
            &mut self,
            _operands: &carried::Fneg64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Fabs64(
            &mut self,
            _operands: &carried::Fabs64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Vconst128(
            &mut self,
            _operands: &carried::Vconst128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad8x8SZ(
            &mut self,
            _operands: &carried::VLoad8x8SZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad8x8UZ(
            &mut self,
            _operands: &carried::VLoad8x8UZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad16x4LeSZ(
            &mut self,
            _operands: &carried::VLoad16x4LeSZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad16x4LeUZ(
            &mut self,
            _operands: &carried::VLoad16x4LeUZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad32x2LeSZ(
            &mut self,
            _operands: &carried::VLoad32x2LeSZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VLoad32x2LeUZ(
            &mut self,
            _operands: &carried::VLoad32x2LeUZ<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XExtractV8x16(
            &mut self,
            _operands: &carried::XExtractV8x16<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XExtractV16x8(
            &mut self,
            _operands: &carried::XExtractV16x8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XExtractV32x4(
            &mut self,
            _operands: &carried::XExtractV32x4<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XExtractV64x2(
            &mut self,
            _operands: &carried::XExtractV64x2<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FExtractV32x4(
            &mut self,
            _operands: &carried::FExtractV32x4<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FExtractV64x2(
            &mut self,
            _operands: &carried::FExtractV64x2<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertX8(
            &mut self,
            _operands: &carried::VInsertX8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertX16(
            &mut self,
            _operands: &carried::VInsertX16<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertX32(
            &mut self,
            _operands: &carried::VInsertX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertX64(
            &mut self,
            _operands: &carried::VInsertX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertF32(
            &mut self,
            _operands: &carried::VInsertF32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VInsertF64(
            &mut self,
            _operands: &carried::VInsertF64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VShuffle(
            &mut self,
            _operands: &carried::VShuffle<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xadd128(
            &mut self,
            _operands: &carried::Xadd128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xsub128(
            &mut self,
            _operands: &carried::Xsub128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xwidemul64S(
            &mut self,
            _operands: &carried::Xwidemul64S<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_Xwidemul64U(
            &mut self,
            _operands: &carried::Xwidemul64U<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI8(
            &mut self,
            _operands: &carried::AtomicLoadI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI16Little(
            &mut self,
            _operands: &carried::AtomicLoadI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI16Big(
            &mut self,
            _operands: &carried::AtomicLoadI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI32Little(
            &mut self,
            _operands: &carried::AtomicLoadI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI32Big(
            &mut self,
            _operands: &carried::AtomicLoadI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI64Little(
            &mut self,
            _operands: &carried::AtomicLoadI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicLoadI64Big(
            &mut self,
            _operands: &carried::AtomicLoadI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI8(
            &mut self,
            _operands: &carried::AtomicStoreI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI16Little(
            &mut self,
            _operands: &carried::AtomicStoreI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI16Big(
            &mut self,
            _operands: &carried::AtomicStoreI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI32Little(
            &mut self,
            _operands: &carried::AtomicStoreI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI32Big(
            &mut self,
            _operands: &carried::AtomicStoreI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI64Little(
            &mut self,
            _operands: &carried::AtomicStoreI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicStoreI64Big(
            &mut self,
            _operands: &carried::AtomicStoreI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI8(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI16Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI32Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Little(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicCompareAndSwapI64Big(
            &mut self,
            _operands: &carried::AtomicCompareAndSwapI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI8(
            &mut self,
            _operands: &carried::AtomicAddI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI16Little(
            &mut self,
            _operands: &carried::AtomicAddI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI16Big(
            &mut self,
            _operands: &carried::AtomicAddI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI32Little(
            &mut self,
            _operands: &carried::AtomicAddI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI32Big(
            &mut self,
            _operands: &carried::AtomicAddI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI64Little(
            &mut self,
            _operands: &carried::AtomicAddI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAddI64Big(
            &mut self,
            _operands: &carried::AtomicAddI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI8(
            &mut self,
            _operands: &carried::AtomicSubI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI16Little(
            &mut self,
            _operands: &carried::AtomicSubI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI16Big(
            &mut self,
            _operands: &carried::AtomicSubI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI32Little(
            &mut self,
            _operands: &carried::AtomicSubI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI32Big(
            &mut self,
            _operands: &carried::AtomicSubI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI64Little(
            &mut self,
            _operands: &carried::AtomicSubI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSubI64Big(
            &mut self,
            _operands: &carried::AtomicSubI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI8(
            &mut self,
            _operands: &carried::AtomicAndI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI16Little(
            &mut self,
            _operands: &carried::AtomicAndI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI16Big(
            &mut self,
            _operands: &carried::AtomicAndI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI32Little(
            &mut self,
            _operands: &carried::AtomicAndI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI32Big(
            &mut self,
            _operands: &carried::AtomicAndI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI64Little(
            &mut self,
            _operands: &carried::AtomicAndI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicAndI64Big(
            &mut self,
            _operands: &carried::AtomicAndI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI8(
            &mut self,
            _operands: &carried::AtomicNandI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI16Little(
            &mut self,
            _operands: &carried::AtomicNandI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI16Big(
            &mut self,
            _operands: &carried::AtomicNandI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI32Little(
            &mut self,
            _operands: &carried::AtomicNandI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI32Big(
            &mut self,
            _operands: &carried::AtomicNandI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI64Little(
            &mut self,
            _operands: &carried::AtomicNandI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicNandI64Big(
            &mut self,
            _operands: &carried::AtomicNandI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI8(
            &mut self,
            _operands: &carried::AtomicOrI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI16Little(
            &mut self,
            _operands: &carried::AtomicOrI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI16Big(
            &mut self,
            _operands: &carried::AtomicOrI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI32Little(
            &mut self,
            _operands: &carried::AtomicOrI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI32Big(
            &mut self,
            _operands: &carried::AtomicOrI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI64Little(
            &mut self,
            _operands: &carried::AtomicOrI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicOrI64Big(
            &mut self,
            _operands: &carried::AtomicOrI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI8(
            &mut self,
            _operands: &carried::AtomicXorI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI16Little(
            &mut self,
            _operands: &carried::AtomicXorI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI16Big(
            &mut self,
            _operands: &carried::AtomicXorI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI32Little(
            &mut self,
            _operands: &carried::AtomicXorI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI32Big(
            &mut self,
            _operands: &carried::AtomicXorI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI64Little(
            &mut self,
            _operands: &carried::AtomicXorI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicXorI64Big(
            &mut self,
            _operands: &carried::AtomicXorI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI8(
            &mut self,
            _operands: &carried::AtomicExchangeI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI16Little(
            &mut self,
            _operands: &carried::AtomicExchangeI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI16Big(
            &mut self,
            _operands: &carried::AtomicExchangeI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI32Little(
            &mut self,
            _operands: &carried::AtomicExchangeI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI32Big(
            &mut self,
            _operands: &carried::AtomicExchangeI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI64Little(
            &mut self,
            _operands: &carried::AtomicExchangeI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicExchangeI64Big(
            &mut self,
            _operands: &carried::AtomicExchangeI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI8(
            &mut self,
            _operands: &carried::AtomicSignedMinI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI16Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI16Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI32Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI32Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI64Little(
            &mut self,
            _operands: &carried::AtomicSignedMinI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMinI64Big(
            &mut self,
            _operands: &carried::AtomicSignedMinI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI8(
            &mut self,
            _operands: &carried::AtomicSignedMaxI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI16Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI32Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Little(
            &mut self,
            _operands: &carried::AtomicSignedMaxI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicSignedMaxI64Big(
            &mut self,
            _operands: &carried::AtomicSignedMaxI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI8(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI16Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI32Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMinI64Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMinI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI8(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI16Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI16Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI16Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI32Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI32Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI32Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Little(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI64Little<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicUnsignedMaxI64Big(
            &mut self,
            _operands: &carried::AtomicUnsignedMaxI64Big<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_AtomicFence(
            &mut self,
            _operands: &carried::AtomicFence<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSplat8X128(
            &mut self,
            _operands: &carried::VectorSplat8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorLoadX128(
            &mut self,
            _operands: &carried::VectorLoadX128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorStoreX128(
            &mut self,
            _operands: &carried::VectorStoreX128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareEq8X128(
            &mut self,
            _operands: &carried::VectorCompareEq8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorAndX128(
            &mut self,
            _operands: &carried::VectorAndX128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorOrX128(
            &mut self,
            _operands: &carried::VectorOrX128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorBitmask8X128(
            &mut self,
            _operands: &carried::VectorBitmask8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSwizzle8X128(
            &mut self,
            _operands: &carried::VectorSwizzle8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftLeft8X128(
            &mut self,
            _operands: &carried::VectorShiftLeft8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X128(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X128(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShuffle8X128(
            &mut self,
            _operands: &carried::VectorShuffle8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareSlt8X128(
            &mut self,
            _operands: &carried::VectorCompareSlt8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareSlteq8X128(
            &mut self,
            _operands: &carried::VectorCompareSlteq8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareUlt8X128(
            &mut self,
            _operands: &carried::VectorCompareUlt8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareUlteq8X128(
            &mut self,
            _operands: &carried::VectorCompareUlteq8X128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSplat8X256(
            &mut self,
            _operands: &carried::VectorSplat8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorLoadX256(
            &mut self,
            _operands: &carried::VectorLoadX256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorStoreX256(
            &mut self,
            _operands: &carried::VectorStoreX256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareEq8X256(
            &mut self,
            _operands: &carried::VectorCompareEq8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorAndX256(
            &mut self,
            _operands: &carried::VectorAndX256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorOrX256(
            &mut self,
            _operands: &carried::VectorOrX256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorBitmask8X256(
            &mut self,
            _operands: &carried::VectorBitmask8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSwizzle8X256(
            &mut self,
            _operands: &carried::VectorSwizzle8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftLeft8X256(
            &mut self,
            _operands: &carried::VectorShiftLeft8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X256(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X256(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShuffle8X256(
            &mut self,
            _operands: &carried::VectorShuffle8X256<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSplat8X512(
            &mut self,
            _operands: &carried::VectorSplat8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorLoadX512(
            &mut self,
            _operands: &carried::VectorLoadX512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorStoreX512(
            &mut self,
            _operands: &carried::VectorStoreX512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorCompareEq8X512(
            &mut self,
            _operands: &carried::VectorCompareEq8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorAndX512(
            &mut self,
            _operands: &carried::VectorAndX512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorOrX512(
            &mut self,
            _operands: &carried::VectorOrX512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorBitmask8X512(
            &mut self,
            _operands: &carried::VectorBitmask8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorSwizzle8X512(
            &mut self,
            _operands: &carried::VectorSwizzle8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftLeft8X512(
            &mut self,
            _operands: &carried::VectorShiftLeft8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightUnsigned8X512(
            &mut self,
            _operands: &carried::VectorShiftRightUnsigned8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShiftRightSigned8X512(
            &mut self,
            _operands: &carried::VectorShiftRightSigned8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorShuffle8X512(
            &mut self,
            _operands: &carried::VectorShuffle8X512<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32O64(
            &mut self,
            _operands: &carried::XLoad8U32O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32O64(
            &mut self,
            _operands: &carried::XLoad8S32O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32O64(
            &mut self,
            _operands: &carried::XLoad16LeU32O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32O64(
            &mut self,
            _operands: &carried::XLoad16LeS32O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeO64(
            &mut self,
            _operands: &carried::XLoad32LeO64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeO64(
            &mut self,
            _operands: &carried::XLoad64LeO64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8O64(
            &mut self,
            _operands: &carried::XStore8O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeO64(
            &mut self,
            _operands: &carried::XStore16LeO64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeO64(
            &mut self,
            _operands: &carried::XStore32LeO64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeO64(
            &mut self,
            _operands: &carried::XStore64LeO64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32G64(
            &mut self,
            _operands: &carried::XLoad8U32G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32G64(
            &mut self,
            _operands: &carried::XLoad8S32G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32G64(
            &mut self,
            _operands: &carried::XLoad16LeU32G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32G64(
            &mut self,
            _operands: &carried::XLoad16LeS32G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeG64(
            &mut self,
            _operands: &carried::XLoad32LeG64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeG64(
            &mut self,
            _operands: &carried::XLoad64LeG64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8G64(
            &mut self,
            _operands: &carried::XStore8G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeG64(
            &mut self,
            _operands: &carried::XStore16LeG64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeG64(
            &mut self,
            _operands: &carried::XStore32LeG64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeG64(
            &mut self,
            _operands: &carried::XStore64LeG64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64O32(
            &mut self,
            _operands: &carried::XLoad32LeS64O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64Z(
            &mut self,
            _operands: &carried::XLoad32LeS64Z<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64G32(
            &mut self,
            _operands: &carried::XLoad32LeS64G32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64G32Bne(
            &mut self,
            _operands: &carried::XLoad32LeS64G32Bne<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64O64(
            &mut self,
            _operands: &carried::XLoad32LeS64O64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64G64(
            &mut self,
            _operands: &carried::XLoad32LeS64G64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32BeS64O32(
            &mut self,
            _operands: &carried::XLoad32BeS64O32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_VectorXorX128(
            &mut self,
            _operands: &carried::VectorXorX128<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32X32(
            &mut self,
            _operands: &carried::XLoad8U32X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32X32(
            &mut self,
            _operands: &carried::XLoad8S32X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32X32(
            &mut self,
            _operands: &carried::XLoad16LeU32X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32X32(
            &mut self,
            _operands: &carried::XLoad16LeS32X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeX32(
            &mut self,
            _operands: &carried::XLoad32LeX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeX32(
            &mut self,
            _operands: &carried::XLoad64LeX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64X32(
            &mut self,
            _operands: &carried::XLoad32LeS64X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8X32(
            &mut self,
            _operands: &carried::XStore8X32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeX32(
            &mut self,
            _operands: &carried::XStore16LeX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeX32(
            &mut self,
            _operands: &carried::XStore32LeX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeX32(
            &mut self,
            _operands: &carried::XStore64LeX32<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8U32X64(
            &mut self,
            _operands: &carried::XLoad8U32X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad8S32X64(
            &mut self,
            _operands: &carried::XLoad8S32X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeU32X64(
            &mut self,
            _operands: &carried::XLoad16LeU32X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad16LeS32X64(
            &mut self,
            _operands: &carried::XLoad16LeS32X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeX64(
            &mut self,
            _operands: &carried::XLoad32LeX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad64LeX64(
            &mut self,
            _operands: &carried::XLoad64LeX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XLoad32LeS64X64(
            &mut self,
            _operands: &carried::XLoad32LeS64X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore8X64(
            &mut self,
            _operands: &carried::XStore8X64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore16LeX64(
            &mut self,
            _operands: &carried::XStore16LeX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore32LeX64(
            &mut self,
            _operands: &carried::XStore32LeX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_XStore64LeX64(
            &mut self,
            _operands: &carried::XStore64LeX64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemoryCopy(
            &mut self,
            _operands: &carried::MemoryCopy<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemoryMove(
            &mut self,
            _operands: &carried::MemoryMove<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemorySet(
            &mut self,
            _operands: &carried::MemorySet<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemoryCompare(
            &mut self,
            _operands: &carried::MemoryCompare<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemoryCopy8(
            &mut self,
            _operands: &carried::MemoryCopy8<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_MemoryCopy64(
            &mut self,
            _operands: &carried::MemoryCopy64<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_DataAddress(
            &mut self,
            _operands: &carried::DataAddress<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn emit_FunctionAddress(
            &mut self,
            _operands: &carried::FunctionAddress<'_>,
        ) -> Result<()> {
            bail!(Unsupported, "this machine has answered no row")
        }

        #[inline]
        fn select(
            &self,
            _selecting: Selecting<'_, '_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn finish(
            &self,
            _finishing: Finishing<'_, Self::Emit>,
        ) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn open(&mut self, _record: u32) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn close(&mut self) -> Result<usize> {
            Ok(0)
        }

        #[inline]
        fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
            Ok(())
        }

        #[inline]
        fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
            Ok(())
        }
    }

    /// The instructions every judge below walks, and the rows they name.
    ///
    /// Chosen for the shapes the record exists for: a row with no operands, a
    /// row of same-typed registers, the two addressed rows whose adjacent
    /// `u8` slots mean opposite things, the one row that borrows its
    /// landings, and the two rows that carry a record and a counter.
    fn walked() -> ([OpCode<'static>; 11], [Opcode; 11]) {
        const LANDINGS: [Option<u32>; 3] = [Some(4), Some(9), None];

        (
            [
                OpCode::Nop(carried::Nop {}),
                OpCode::XDiv32S(carried::XDiv32S {
                    into: Banked {
                        register: Register::R0,
                        file: IntegerFile,
                    },
                    lhs: Banked {
                        register: Register::R1,
                        file: IntegerFile,
                    },
                    rhs: Banked {
                        register: Register::R2,
                        file: IntegerFile,
                    },
                }),
                OpCode::XLoad32LeO32(carried::XLoad32LeO32 {
                    base: Banked {
                        register: Register::R7,
                        file: IntegerFile,
                    },
                    displacement: -16,
                    value: Banked {
                        register: Register::R3,
                        file: IntegerFile,
                    },
                }),
                OpCode::XLoad32LeG32(carried::XLoad32LeG32 {
                    address: Banked {
                        register: Register::R4,
                        file: IntegerFile,
                    },
                    bound: Banked {
                        register: Register::R3,
                        file: IntegerFile,
                    },
                    displacement: 5,
                    memory: Banked {
                        register: Register::R2,
                        file: IntegerFile,
                    },
                    value: Banked {
                        register: Register::R1,
                        file: IntegerFile,
                    },
                }),
                OpCode::BrTable32(carried::BrTable32 {
                    arms: &LANDINGS,
                    index: Banked {
                        register: Register::R1,
                        file: IntegerFile,
                    },
                }),
                OpCode::MemoryCopy8(carried::MemoryCopy8 {
                    destination: Banked {
                        register: Register::R3,
                        file: IntegerFile,
                    },
                    source: Banked {
                        register: Register::R7,
                        file: IntegerFile,
                    },
                }),
                OpCode::MemoryCopy64(carried::MemoryCopy64 {
                    destination: Banked {
                        register: Register::R7,
                        file: IntegerFile,
                    },
                    source: Banked {
                        register: Register::R3,
                        file: IntegerFile,
                    },
                }),
                OpCode::DataAddress(carried::DataAddress {
                    into: Banked {
                        register: Register::R2,
                        file: IntegerFile,
                    },
                    target_index: 11,
                    target_offset: 13,
                }),
                OpCode::FunctionAddress(carried::FunctionAddress {
                    into: Banked {
                        register: Register::R4,
                        file: IntegerFile,
                    },
                    target_index: 17,
                    target_offset: 19,
                }),
                OpCode::Call(carried::Call { record: 9 }),
                OpCode::Trap(carried::Trap { site: 22 }),
            ],
            [
                Opcode::Nop,
                Opcode::XDiv32S,
                Opcode::XLoad32LeO32,
                Opcode::XLoad32LeG32,
                Opcode::BrTable32,
                Opcode::MemoryCopy8,
                Opcode::MemoryCopy64,
                Opcode::DataAddress,
                Opcode::FunctionAddress,
                Opcode::Call,
                Opcode::Trap,
            ],
        )
    }

    /// The entry reaches the row its value names.
    ///
    /// A caller holds an instruction as a value and makes one call. It never
    /// names a row's own method, so it has nowhere to write a branch, and the
    /// branch it does not write is the one this checks was written correctly
    /// in the trait's default entry.
    #[test]
    fn the_entry_reaches_the_row_the_value_names() {
        let (instructions, rows) = walked();
        let mut machine = Naming::default();

        for instruction in &instructions {
            machine.emit(instruction).unwrap();
        }

        assert!(answered(Answered {
            reached: &machine.reached,
            rows: &rows,
        }));
    }

    /// A body that gives up its row is not read as having answered it.
    ///
    /// The negative half of the judge above, and the failure a coverage read
    /// cannot see: this machine implements every row under every name, so
    /// counting names reads it as complete. What it does not do is answer any
    /// of them, and the judge says so.
    #[test]
    fn a_body_that_gives_up_its_row_is_not_read_as_answering_it() {
        let (instructions, rows) = walked();
        let mut machine = Forgetting::default();

        for instruction in &instructions {
            machine.emit(instruction).unwrap();
        }

        assert_eq!(machine.reached.len(), rows.len());
        assert!(!answered(Answered {
            reached: &machine.reached,
            rows: &rows,
        }));
    }

    /// A body that refuses is not read as having answered.
    ///
    /// The second thing the name cannot see. Every method exists, the trait
    /// is implemented whole, and the machine answers nothing. The judge
    /// separates it from the machine that answers, and the count of methods
    /// does not.
    #[test]
    fn a_body_that_refuses_is_not_read_as_answering() {
        let (instructions, rows) = walked();
        let mut machine = Refusing::default();

        for instruction in &instructions {
            assert!(machine.emit(instruction).is_err());
        }

        assert!(machine.reached.is_empty());
        assert!(!answered(Answered {
            reached: &machine.reached,
            rows: &rows,
        }));
    }

    /// Two operands of one type reach the method under the names they were
    /// written with.
    ///
    /// `value` and `base` are both `Banked<IntegerFile>` and adjacent, and the
    /// file they carry cannot tell them apart because a load addresses and
    /// defines the same file. Written positionally the other way round, the
    /// call compiled and the machine loaded through the wrong register;
    /// written as fields, the two spellings are two values, and this checks
    /// that the difference survives the entry, the distribution and the
    /// method rather than only the struct.
    ///
    /// The two expected spellings are formatted from the very operands that
    /// were written, so what is asserted is that *this* value arrived under
    /// *that* name. A rendering spelled out here would be a second statement
    /// of how a register operand prints, and would turn red for a change to
    /// the spelling rather than for an operand reaching the wrong name.
    #[test]
    fn two_operands_of_one_type_reach_the_method_under_their_own_names() {
        let addressed = Banked {
            register: Register::R7,
            file: IntegerFile,
        };
        let defined = Banked {
            register: Register::R3,
            file: IntegerFile,
        };
        let written = OpCode::XLoad32LeO32(carried::XLoad32LeO32 {
            base: addressed,
            displacement: 0,
            value: defined,
        });
        let swapped = OpCode::XLoad32LeO32(carried::XLoad32LeO32 {
            base: defined,
            displacement: 0,
            value: addressed,
        });
        let mut machine = Naming::default();

        machine.emit(&written).unwrap();
        machine.emit(&swapped).unwrap();

        assert_eq!(machine.reached[0].row, machine.reached[1].row);
        assert_ne!(machine.reached[0].operands, machine.reached[1].operands);
        assert!(
            machine.reached[0]
                .operands
                .contains(&format!("value: {defined:?}")),
            "value reached the method as something other than {defined:?}: {}",
            machine.reached[0].operands,
        );
        assert!(
            machine.reached[0]
                .operands
                .contains(&format!("base: {addressed:?}")),
            "base reached the method as something other than {addressed:?}: {}",
            machine.reached[0].operands,
        );
    }

    /// A borrow and a box reach the row the machine they hold would.
    ///
    /// The forwarding bodies have no other caller in this crate, so without
    /// this the two wrappers are compiled and never asked. Each is entered
    /// through the trait by name rather than by method syntax, because method
    /// syntax would reach the held machine directly and judge nothing.
    #[test]
    fn a_borrow_and_a_box_reach_the_row_the_machine_they_hold_would() {
        let (instructions, rows) = walked();

        let mut machine = Naming::default();
        let mut borrowed = &mut machine;
        for instruction in &instructions {
            Emitter::emit(&mut borrowed, instruction).unwrap();
        }
        assert!(answered(Answered {
            reached: &machine.reached,
            rows: &rows,
        }));

        let mut boxed = Box::new(Naming::default());
        for instruction in &instructions {
            Emitter::emit(&mut boxed, instruction).unwrap();
        }
        assert!(answered(Answered {
            reached: &boxed.reached,
            rows: &rows,
        }));
    }
}
