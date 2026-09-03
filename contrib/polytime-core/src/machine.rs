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
    placement::Placed,
};
use ::polyasm_format::ir::{Program, Step};

/// What a machine writes, which is everything it answers without a program.
///
/// A machine is where hardware dependency lives, and almost none of it needs
/// to know which program is being compiled: how wide its file is, what one
/// step is selected as, what a selection becomes in bytes, and the thirty
/// directives a backend walks are all answers about the *target*. Only
/// [`Machine::region`] and [`Machine::upper_bound`] read a program, and those
/// two live on [`Machine`].
///
/// The split is what makes method syntax work. `P` is a parameter of
/// [`Machine`], so a method that never mentions it gives inference nothing to
/// solve from, and a machine implementing `Machine<P>` for every `P` (which
/// every machine here does) leaves `machine.open(0)` ambiguous with no way for
/// a caller to say which `P` it means. Naming the two that read a program apart
/// from the thirty that do not is the type stating what holds of the
/// thirty.
///
/// [`Self::REGISTERS`] is an associated constant,
/// because the width is a fact the machine answers and not one a caller
/// supplies. That costs object-safety, which costs nothing here: `dyn` is a
/// means of storage in this crate and never one of passing, and a set of
/// unlike machines is a tuple whose members are each monomorphised.
///
/// **Every directive that writes a value carries the opcode tag, and the tag is
/// what says which register bank and which width.** `Fadd32` and `Xadd32` are
/// one directive, not two: the machine reads the tag through `polyasm-format`
/// and learns from it that one writes the float file and the other the integer
/// file. The alternative is a directive per bank (a `emit_const` beside a
/// `emit_const_float`, and so on down the family), and it is worse twice over.
/// It triples a surface of thirty methods, and it puts the bank in
/// the *caller's* hands, so a walk that classifies one opcode wrongly hands a
/// float to the integer file and the machine writes the wrong slot without
/// refusing. A tag cannot be wrong that way: it names one instruction, and what
/// that instruction is is the registry's answer and no one else's.
///
/// That is why [`Self::emit_const`] and [`Self::emit_move`] take an
/// `operation` they otherwise have no use for. Neither needs it to know
/// *what* to write; both need it to know *where*.
///
/// The tags are plain `u32`, and no decoded enum, so this crate never
/// owns a second spelling of the instruction set: an opcode added to
/// `polyasm-format` needs no change here.
///
/// No method allocates. A machine can be hardware and hardware has no heap, so
/// every answer is written into a caller's slice and its length returned.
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
    pub bases: u32,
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
    /// The same bit set [`Emitter::emit_frame_open`] is handed. A walk cannot
    /// say where those registers land, because where a machine puts them is
    /// the machine's own layout, so the set travels down and the machine
    /// answers whether the cell clears it.
    pub saved: u32,
}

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
    /// The default refuses. A machine whose lowering has not been written
    /// against this pair says so at the step that asked, rather than writing
    /// nothing and answering that it wrote nothing.
    #[inline]
    fn select(&self, _step: Step, _into: &mut [Self::Emit]) -> Result<usize> {
        refuse!(
            Unsupported,
            "this machine selects no instruction for a step yet"
        )
    }

    /// Writes the bytes a selection becomes, and answers how many.
    ///
    /// This is the byte emission, and it is where the machine takes over the
    /// emit role once spread across every frontend: a frontend stops at moving
    /// source semantics into PolyASM's vocabulary and assigning its own SSA to
    /// PolyASM registers, and everything after that is here. It is also where
    /// a transfer's target becomes an offset, because only a walk over the
    /// whole selection knows what each emit costs.
    ///
    /// The default refuses, for the same reason [`Self::select`] does.
    #[inline]
    fn finish(&self, _emits: &[Self::Emit], _into: &mut [u8]) -> Result<usize> {
        refuse!(
            Unsupported,
            "this machine writes no bytes for a selection yet"
        )
    }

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

    /// Directs a constant into a register.
    ///
    /// The value is a hundred and twenty-eight bits because `Vconst128`
    /// names that many, and a narrower parameter would leave this directive
    /// unable to carry the only constant a vector file takes. `operation`
    /// says which file receives it, so the wider parameter costs eight bytes
    /// per constant step and buys the whole vector bank.
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()>;

    /// Directs one register's value into another.
    ///
    /// `operation` distinguishes `Xmov` from `Fmov`, which name the same
    /// move of two different files.
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()>;

    /// Writes one of two operands into a register, chosen by a third.
    ///
    /// The condition is read at thirty-two bits at both widths, which is the
    /// format's rule, and no machine's: a condition whose only set
    /// bits sit above bit thirty-one is false. `operation` is the opcode tag,
    /// so how wide the written value is and which bank it belongs to are both
    /// read off it and neither is a separate parameter.
    ///
    /// A directive of its own and not an expansion, because both ways of
    /// expanding it are closed. Spelling it as a branch needs a label on the
    /// join, and [`Self::emit_label`] names a *directed step*, so there is no
    /// way to name a point inside the run of instructions one step becomes;
    /// and a machine holding guest registers in host ones has a single linear
    /// cache that does not fork, so the path taken and the path fallen
    /// through would disagree about what is held. Spelling it as mask
    /// arithmetic needs a spare guest register, and a walk has none to
    /// allocate.
    ///
    /// The default refuses, because a machine with no conditional move has
    /// none, and saying so at the step that asked is better than writing a
    /// branch that is wrong about the register file.
    #[inline]
    fn emit_select(
        &mut self,
        _operation: u32,
        _into: u8,
        _condition: u8,
        _when_true: u8,
        _when_false: u8,
    ) -> Result<()> {
        refuse!(Unsupported, "this machine spells no conditional select")
    }

    /// Directs an arithmetic or logical step.
    ///
    /// `operation` is the PolyASM opcode tag the step came from, so a machine
    /// reads it through the format rather than through a table of its own.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;

    /// Multiplies two registers and adds a third, into one register.
    ///
    /// A directive of its own and not the multiply-then-add pair a walk hands
    /// over for every other fused step, because that pair cannot express the
    /// case where the register written is the one accumulated into: the
    /// multiply would land on the addend before the add ever read it, and a
    /// walk holds no spare guest register to move it out of the way. The
    /// machine is asked for the whole step instead, and answers it with
    /// whatever register it reserved for itself.
    ///
    /// `operation` is the opcode tag the step came from, so the width is read
    /// through the format rather than through a table here.
    ///
    /// The default refuses. A machine with no register of its own to hold the
    /// product has no way to spell this, and saying so at the step that asked
    /// is better than writing a multiply that destroys the addend.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _addend: u8,
    ) -> Result<()> {
        refuse!(Unsupported, "this machine spells no fused multiply-add")
    }
    /// Multiplies two registers into a product twice as wide as either.
    ///
    /// A directive of its own because it writes *two* registers, and no other
    /// directive here does. The low half and the high half are one
    /// instruction's answer on most silicon, so splitting it into a multiply
    /// and a high multiply would make a machine compute the product twice.
    ///
    /// `operation` is the opcode tag, so whether the product is signed and
    /// how wide the operands are is read through the format.
    ///
    /// The default refuses, because a machine with no double-width product
    /// has none.
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        _operation: u32,
        _low: u8,
        _high: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        refuse!(Unsupported, "this machine spells no widening multiply")
    }

    /// Directs an arithmetic step whose right operand is a constant.
    ///
    /// Every loop counter and every pointer stride is spelled this way,
    /// `Xadd64U32`, `Xsub64U8` and their kin. Unlike
    /// [`Self::emit_memory_constant`] this is **not** declinable: a decline
    /// would leave the backend to materialise the constant, and the only
    /// register it may safely write is `into`, which works only where `into !=
    /// left`, exactly what a loop counter is not. A machine that cannot fold an
    /// immediate says so in
    /// [`crate::capability::Instructions::fold_immediate`], which a backend
    /// reads before it walks so its extent stays exact.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()>;

    /// Directs a load, by the PolyASM opcode tag it came from.
    ///
    /// The tag carries width, signedness and addressing family together: an
    /// eight-bit signed load and an eight-bit unsigned one are both one byte
    /// wide and are not the same instruction.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;

    /// Directs a store, by the PolyASM opcode tag it came from.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;

    /// Directs an unconditional transfer.
    ///
    /// `target` is the ordinal of the directed step within the open record,
    /// zero-based, counting only steps the backend directed. A program
    /// counter will not do: a backend deletes steps.
    fn emit_jump(&mut self, target: u32) -> Result<()>;

    /// Directs a transfer taken when the compared operands say so.
    ///
    /// The PolyASM branch tag carries the comparison, so a machine that fuses
    /// a compare into a branch may. Materialising the predicate into a
    /// register first would cost a set, a widen and a test where one compare
    /// and one branch would do.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()>;

    /// Marks the step something transfers to.
    ///
    /// Directed immediately before any step named by a jump or a branch.
    /// Without it a machine holding guest registers in host registers cannot
    /// know where to write them back, so it either spills at every step or is
    /// wrong.
    fn emit_label(&mut self, step: u32) -> Result<()>;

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

    /// Names whether the step directed next reaches the promoted cell.
    ///
    /// Directed before every step of the record, the way [`Self::live`] is,
    /// because a base register is not the question. A guest re-forms the
    /// address of its own local wherever it reads one, and the register it
    /// lands in is whichever one is free, so the same register addresses the
    /// cell at one step of a record and something else at another. The walk
    /// answers which *points* reach the cell, and this carries that answer
    /// one point at a time.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that reads and writes the cell in the guest's memory
    /// wherever the record names it is correct whatever this says.
    #[inline]
    fn at_cell(&mut self, _reaches: bool) {}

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

    /// Names whether the landing directed next is arrived at from more than
    /// one place.
    ///
    /// Directed before [`Self::emit_label`] and read by it, because a landing
    /// is the only point the answer says anything about. A landing more than
    /// one edge reaches is a point where the machine knows no single
    /// arrangement of its own registers, so whatever it holds has to be
    /// written where every edge agrees to look, which is the register file. A
    /// landing one edge reaches has no such disagreement to settle.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine that writes the file at every landing is correct
    /// whatever this says, and a walk that answers nothing leaves every
    /// machine exactly where it stands.
    #[inline]
    fn joined(&mut self, _elsewhere: bool) {}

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

    /// Names whether the step directed next sits on a chain some loop carries
    /// around its own back edge.
    ///
    /// Directed before every step of the record, the way [`Self::at_cell`] is,
    /// because what it separates is one step from the one beside it and not
    /// one record from another. A machine reads it where it holds two
    /// spellings of the same step whose costs differ in latency rather than in
    /// count: the shorter-latency one belongs wherever a turn of a loop waits
    /// on the answer, and the fewer-instruction one wherever nothing waits.
    ///
    /// The default accepts it and does nothing, for the reason [`Self::live`]
    /// has one: a machine with one spelling per step is correct whatever this
    /// says. A walk that answers nothing leaves every step named as carried,
    /// which is the answer that keeps whatever a machine spelled before.
    #[inline]
    fn chained(&mut self, _carried: bool) {}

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

    /// Directs the frame pointer into a register.
    ///
    /// The guest reads it wherever it takes the address of one of its own
    /// locals, which every body that allocates does.
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()>;

    /// Directs a call of one record.
    /// Directs a call into another record, placing its arguments first.
    ///
    /// `arguments` names the registers the call carries, in the order the
    /// convention passes them: the value in `arguments[i]` becomes the value
    /// register `i` holds when the callee is entered. It is empty for a call
    /// whose caller places them itself, which is what PolyASM's plain `Call`
    /// spells; `Call1` through `Call4` name one to four.
    ///
    /// **Every source is read before any destination is written.** The
    /// destinations are the first registers of the file, so one argument's
    /// source stands where an earlier one lands: `call2 x24, x0` passes the
    /// value `x0` holds on the way in, and a machine that moved them one at
    /// a time would pass the first argument twice. That is a parallel move,
    /// which needs somewhere to stand, and only the machine has one, which is
    /// why this is one directive and not a run of [`Self::emit_move`]s.
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()>;

    /// Directs a call of whatever record a register names.
    fn emit_call_indirect(&mut self, register: u8) -> Result<()>;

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
    /// The default refuses. A machine that has never been placed beside
    /// another is not wrong to have no answer here, and a refusal at the site
    /// that asked is better than a call that silently entered the wrong body.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        _record: u32,
        _machine: Placed,
    ) -> Result<()> {
        refuse!(
            Unsupported,
            "this machine reaches no record placed on another machine"
        )
    }

    /// Directs a host call by ordinal.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()>;

    /// Directs a frame to be opened, preserving the registers `saved` names.
    ///
    /// `saved` is a bit set over PolyASM's callee-saved bank: bit `n` names
    /// guest register `16 + n`. It has to be carried here and cannot be left
    /// to the walk, because preserving a register means storing it somewhere
    /// and only the machine knows where its frame is. A walk that tried would
    /// have to write a register the step does not name, and it has no
    /// liveness that would make that safe.
    ///
    /// An empty set is an ordinary value and not an absence: a body that
    /// saves nothing opens a frame that preserves nothing, which is what
    /// PolyASM's plain `PushFrame` asks for.
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()>;

    /// Directs a frame to be closed, restoring the registers `saved` names.
    ///
    /// The same bit set [`Self::emit_frame_open`] is given, and it must be
    /// the same one: a close that restored a different set would leave the
    /// caller holding registers the callee overwrote. PolyASM pairs the two
    /// masks in `PushFrameSave` and `PopFrameRestore`, so a body that does
    /// not pair them is malformed rather than merely unusual.
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()>;

    /// Directs a unary step, an extension, a truncation, a negation.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()>;

    /// Directs a bulk memory step.
    ///
    /// The guest names `memcpy`, `memmove`, `memset` and `memcmp` as closed
    /// helper records, and a machine answers each however it can, a host
    /// routine, an inline expansion, a DMA engine. `helper` is the tag of
    /// [`::polytime_portable::portable::decode::MemoryHelper`]; `count` is a
    /// register, so a machine that wants to expand a constant length asks the
    /// backend rather than guessing.
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()>;

    /// Directs a bulk memory step whose length the backend knows.
    ///
    /// Answering `false` declines the constant form, and the backend follows
    /// with [`Self::emit_memory`] instead. This is how a machine that can
    /// expand a short copy in place takes the chance and one that cannot
    /// passes.
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool>;

    /// Directs a vector step, by the PolyASM opcode tag it came from.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;

    /// Directs a byte shuffle, which names where every output lane reads from.
    ///
    /// `mask` is the wide immediate the step carries: byte `i` of it names
    /// where output lane `i` reads from, zero through fifteen indexing `left`
    /// and sixteen through thirty-one indexing `right`. It is a parameter and
    /// not something the machine fetches, because a machine is handed one
    /// directive at a time and never the program.
    ///
    /// Apart from [`Self::emit_vector`] because a shuffle is not two whole
    /// vectors answering a third: it is two vectors and a constant, and the
    /// constant is what the whole instruction does. A machine given the pair
    /// without it shuffles by whatever the register it reads happens to hold.
    ///
    /// The default refuses, exactly as [`Self::select`] does.
    #[inline]
    fn emit_shuffle(
        &mut self,
        operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _mask: u128,
    ) -> Result<()> {
        refuse!(
            Unsupported,
            "this machine spells no byte shuffle for {operation}"
        )
    }

    /// Directs one lane of a vector out into a scalar register, or one scalar
    /// register into one lane.
    ///
    /// `lane` is the index the step's immediate carries, and how many lanes
    /// there are to index and how wide each is are
    /// [`::polyasm_format::packed::Lane`]'s answer, declared on the opcode.
    /// A machine reads that declaration rather than the tag's spelling,
    /// because `VInsertX8` and `VInsertX64` differ by nothing else.
    ///
    /// `value` is the scalar side and is read only by a step that writes a
    /// lane; a step that reads one names two registers and leaves it alone.
    /// Both are passed rather than two directives, because which of the two
    /// this is is the opcode's answer and a caller that had to decide would
    /// be reading the name again.
    ///
    /// Apart from [`Self::emit_vector`] for the reason [`Self::emit_shuffle`]
    /// is: a lane access is not two whole vectors answering a third, it is a
    /// vector, a scalar and a constant, and the constant is half of what the
    /// instruction does. A machine given the registers without it would work
    /// on whichever lane it happened to pick.
    ///
    /// The default refuses, exactly as [`Self::select`] does.
    #[inline]
    fn emit_lane(
        &mut self,
        operation: u32,
        _into: u8,
        _vector: u8,
        _value: u8,
        _lane: u32,
    ) -> Result<()> {
        refuse!(
            Unsupported,
            "this machine spells no lane access for {operation}"
        )
    }

    /// Directs a sum or a difference twice as wide as a register.
    ///
    /// Six registers, because both operands and the answer are pairs: a low
    /// half and a high half each, little end first, which is the order
    /// PolyASM's `Xadd128` takes them in. One directive and never a plain add
    /// beside a carry step, because the carry out of the low half is a flag
    /// on most silicon and a register on the rest, and a walk that spelled
    /// the pair would have to name a place for it that no format field holds.
    ///
    /// The default refuses, exactly as [`Self::select`] does, so a machine
    /// whose lowering stands against no doubled-width sum says
    /// so at the step that asked and never answers half of one.
    #[inline]
    fn emit_add_wide(
        &mut self,
        operation: u32,
        _low: u8,
        _high: u8,
        _left_low: u8,
        _left_high: u8,
        _right_low: u8,
        _right_high: u8,
    ) -> Result<()> {
        refuse!(
            Unsupported,
            "this machine spells no doubled-width sum for {operation}"
        )
    }

    /// Directs an atomic step, by the PolyASM opcode tag it came from.
    ///
    /// The address is `base` plus `offset`, and both halves are carried
    /// because the format spells an atomic's address that way and neither
    /// half alone is one. A directive that named only the base reached the
    /// guest's memory wherever the base happened to point, which under
    /// concurrency is a wrong answer no run reports, so every machine here
    /// is handed the displacement whether or not it folds it into an
    /// instruction.
    ///
    /// `into` is the register the observed value is answered in and is also
    /// the register a compare-and-swap reads its expected value out of;
    /// `operand` is the value the operation combines or stores. Which of the
    /// two a step names is [`::polyasm_format::executable::AtomicOperation`]'s
    /// answer, read off the tag, and never a decision made here.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()>;

    /// Directs the refusal one guard decided on.
    ///
    /// A [`crate::plugin::Guard`] decides whether a site needs one; this
    /// is what the site becomes when it does.
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()>;

    /// Directs a return from the record being emitted.
    fn emit_return(&mut self) -> Result<()>;
}

/// One machine, asked about one program.
///
/// Everything a machine can answer without being handed a program is
/// [`Emitter`], and this is the rest: the two methods that walk a record.
/// The split is not a tidying. `P` is a parameter of the trait, so a method
/// that does not mention it cannot have it inferred from its own call, and a
/// machine carrying a blanket implementation over every `P` leaves every one of
/// the thirty directives below ambiguous at method syntax. Naming the two
/// that read a program apart from the thirty that do not is the type saying
/// what holds.
pub trait Machine<P: Program + ?Sized = ()>: Emitter {
    /// Selects the instructions one whole record becomes.
    ///
    /// The default calls [`Self::select`] over the record's steps in turn.
    /// **Sequentiality is a property of this default and not a requirement of
    /// the trait**, which is what leaves room for a machine that takes a
    /// kernel whole: a GPU or a DPU overrides this and never sees a step on
    /// its own.
    fn region(
        &self,
        program: &P,
        record: u32,
        into: &mut [Self::Emit],
    ) -> Result<usize> {
        let steps = program.steps(record);
        let mut written = 0_usize;
        for index in 0..steps {
            let Some(step) = program.step(record, index) else {
                refuse!(
                    InvalidData,
                    "record {record} names {steps} steps and has no step \
                     {index}"
                )
            };
            let Some(rest) = into.get_mut(written..) else {
                refuse!(
                    InvalidInput,
                    "a record is lent room for {written} emits and needs \
                     more"
                )
            };
            written += self.select(step, rest)?;
        }
        Ok(written)
    }

    /// Answers the most emits one record can produce.
    ///
    /// The caller lends exactly this many, so the machine says how much room
    /// its own selection needs rather than the caller guessing. It is an upper
    /// bound and not a count: a selection that comes in under it is ordinary,
    /// and one that would go over it is a machine that answered wrongly.
    fn upper_bound(&self, program: &P, record: u32) -> usize;
}

/// The machine that emits nothing.
///
/// The unit type is that machine. It is the empty program, the
/// identity of plugin chaining and the placement that moves nothing, so a
/// runtime assembled without a machine names `()`, and no second
/// spelling of the same idea; its state half is
/// [`crate::environment::Environment`] for `()`, which holds no memory and
/// no registers.
impl Emitter for () {
    /// The empty instruction, because nothing is written.
    ///
    /// A real instruction type here would say this machine has an encoding,
    /// and it has none: the unit type is the whole of what it emits.
    type Emit = ();

    /// No registers at all, which is the file a machine that runs
    /// nothing has. A width borrowed from some real machine would
    /// promise a register file that nothing here can hold.
    const REGISTERS: usize = 0;

    /// Selects nothing and reports that nothing is selected.
    ///
    /// Accepted rather than refused for the same reason the directives below
    /// are: a backend may walk a whole program against this machine, which is
    /// what makes it the baseline a real machine's output is compared
    /// against.
    #[inline]
    fn select(&self, _step: Step, _into: &mut [Self::Emit]) -> Result<usize> {
        Ok(0)
    }

    /// Writes no bytes and reports a length of zero, which is exactly how
    /// many are written.
    #[inline]
    fn finish(&self, _emits: &[Self::Emit], _into: &mut [u8]) -> Result<usize> {
        Ok(0)
    }

    /// Opens nothing. Accepted rather than refused so that a backend can walk a
    /// whole program against this machine, which is what makes it usable as the
    /// baseline a real machine's output is compared against.
    #[inline]
    fn open(&mut self, _record: u32) -> Result<()> {
        Ok(())
    }

    /// Reports a record length of zero bytes, which is exactly how much is
    /// written.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        Ok(0)
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_const(
        &mut self,
        _operation: u32,
        _register: u8,
        _value: u128,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_move(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Overridden rather than inherited, for the same reason every directive
    /// above is: a runtime assembled without a machine still walks its
    /// program, and the refusal belongs at [`Self::enter`].
    #[inline]
    fn emit_select(
        &mut self,
        _operation: u32,
        _into: u8,
        _condition: u8,
        _when_true: u8,
        _when_false: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_binary(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Overridden rather than inherited, for the same reason every directive
    /// above is: a runtime assembled without a machine still walks its
    /// program, and the refusal belongs at [`Self::enter`].
    #[inline]
    fn emit_multiply_add(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _addend: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Overridden rather than inherited, for the same reason every directive
    /// above is: a runtime assembled without a machine still walks its
    /// program, and the refusal belongs at [`Self::enter`].
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        _operation: u32,
        _low: u8,
        _high: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_binary_constant(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _immediate: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_load(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_store(
        &mut self,
        _operation: u32,
        _from: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_jump(&mut self, _target: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_branch(
        &mut self,
        _operation: u32,
        _left: u8,
        _right: u8,
        _immediate: i64,
        _target: u32,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_frame_pointer(&mut self, _into: u8) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_call(&mut self, _record: u32, _arguments: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_host_call(&mut self, _ordinal: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_frame_open(&mut self, _bytes: u32, _saved: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_frame_close(&mut self, _bytes: u32, _saved: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_unary(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Declines the constant form, so the backend follows with
    /// [`Self::emit_memory`].
    ///
    /// `false` rather than `true` keeps this machine on the path a real machine
    /// that cannot expand a constant length would take; taking the constant
    /// form here would make the backend emit a different directive sequence
    /// against the baseline than against such a machine.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing, for the reason every other
    /// directive here does: an unassembled runtime refuses at
    /// [`Self::enter`], which is where "no machine is assembled" is the
    /// honest answer, and not at a step that reads like a lowering gap.
    #[inline]
    fn emit_shuffle(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _mask: u128,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing, for the reason every other
    /// directive here does: an unassembled runtime refuses at
    /// [`Self::enter`], which is where "no machine is assembled" is the
    /// honest answer, and not at a step that reads like a lowering gap.
    #[inline]
    fn emit_lane(
        &mut self,
        _operation: u32,
        _into: u8,
        _vector: u8,
        _value: u8,
        _lane: u32,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing, for the reason every other
    /// directive here does: an unassembled runtime refuses at
    /// [`Self::enter`], which is where "no machine is assembled" is the
    /// honest answer, and not at a step that reads like a lowering gap.
    #[inline]
    fn emit_add_wide(
        &mut self,
        _operation: u32,
        _low: u8,
        _high: u8,
        _left_low: u8,
        _left_high: u8,
        _right_low: u8,
        _right_high: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine is assembled".
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        Ok(())
    }
}

/// The unit machine walks no program, and answers so for the one it is
/// handed.
impl<P: Program + ?Sized> Machine<P> for () {
    /// Answers that no record produces any emit, so a caller sizing a buffer
    /// from this reserves nothing.
    #[inline]
    fn upper_bound(&self, _program: &P, _record: u32) -> usize {
        0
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
/// borrows, a machine that overrode `emit_call_foreign` would silently refuse
/// through the borrow.
impl<T: Emitter + ?Sized> Emitter for &mut T {
    /// The borrowed machine's own instruction, so a borrow selects into
    /// exactly what the value it borrows selects into.
    type Emit = T::Emit;

    /// The borrowed machine's own width, so a borrow and the value
    /// it borrows answer the same file length.
    const REGISTERS: usize = T::REGISTERS;

    /// Forwards to the value borrowed.
    #[inline]
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        (**self).select(step, into)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        (**self).finish(emits, into)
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
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        (**self).emit_const(operation, register, value)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_move(operation, into, from)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        (**self).emit_select(operation, into, condition, when_true, when_false)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_binary(operation, into, left, right)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        (**self).emit_multiply_add(operation, into, left, right, addend)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_multiply_wide(operation, low, high, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        (**self).emit_binary_constant(operation, into, left, immediate)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_load(operation, into, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_store(operation, from, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        (**self).emit_jump(target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        (**self).emit_branch(operation, left, right, immediate, target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        (**self).emit_label(step)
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
    fn at_cell(&mut self, reaches: bool) {
        (**self).at_cell(reaches)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        (**self).pressure(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn joined(&mut self, elsewhere: bool) {
        (**self).joined(elsewhere)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn counted(&mut self, registers: u32) {
        (**self).counted(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn chained(&mut self, carried: bool) {
        (**self).chained(carried)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        (**self).emit_frame_pointer(into)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        (**self).emit_call(record, arguments)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        (**self).emit_call_indirect(register)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: Placed,
    ) -> Result<()> {
        (**self).emit_call_foreign(record, machine)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        (**self).emit_host_call(ordinal)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()> {
        (**self).emit_frame_open(bytes, saved)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()> {
        (**self).emit_frame_close(bytes, saved)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_unary(operation, into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        (**self).emit_memory(helper, destination, source, count)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        (**self).emit_memory_constant(helper, destination, source, bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_vector(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        (**self).emit_atomic(operation, into, base, offset, operand)
    }

    /// Forwards to the value borrowed, so a borrowed machine that spells a
    /// byte shuffle is not answered by the refusing default instead.
    #[inline]
    fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        (**self).emit_shuffle(operation, into, left, right, mask)
    }

    /// Forwards to the value borrowed, so a borrowed machine that spells a
    /// doubled-width sum is not answered by the refusing default instead.
    #[inline]
    fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        (**self).emit_add_wide(
            operation, low, high, left_low, left_high, right_low, right_high,
        )
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        (**self).emit_trap(kind, pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        (**self).emit_return()
    }
}

/// A borrow walks the program the borrowed machine walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for &mut T {
    /// Forwarded rather than inherited, so a borrow of a machine that takes a
    /// kernel whole does not fall back to the sequential default.
    #[inline]
    fn region(
        &self,
        program: &P,
        record: u32,
        into: &mut [Self::Emit],
    ) -> Result<usize> {
        (**self).region(program, record, into)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        (**self).upper_bound(program, record)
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

    /// Forwards to the value held.
    #[inline]
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        (**self).select(step, into)
    }

    /// Forwards to the value held.
    #[inline]
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        (**self).finish(emits, into)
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
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        (**self).emit_const(operation, register, value)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_move(operation, into, from)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        (**self).emit_select(operation, into, condition, when_true, when_false)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_binary(operation, into, left, right)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        (**self).emit_multiply_add(operation, into, left, right, addend)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override.
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_multiply_wide(operation, low, high, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        (**self).emit_binary_constant(operation, into, left, immediate)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_load(operation, into, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_store(operation, from, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        (**self).emit_jump(target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        (**self).emit_branch(operation, left, right, immediate, target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        (**self).emit_label(step)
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
    fn at_cell(&mut self, reaches: bool) {
        (**self).at_cell(reaches)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn pressure(&mut self, registers: u32) {
        (**self).pressure(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn joined(&mut self, elsewhere: bool) {
        (**self).joined(elsewhere)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn counted(&mut self, registers: u32) {
        (**self).counted(registers)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn chained(&mut self, carried: bool) {
        (**self).chained(carried)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn at_pc(&mut self, pc: u32) {
        (**self).at_pc(pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        (**self).emit_frame_pointer(into)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        (**self).emit_call(record, arguments)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        (**self).emit_call_indirect(register)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: Placed,
    ) -> Result<()> {
        (**self).emit_call_foreign(record, machine)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        (**self).emit_host_call(ordinal)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_open(&mut self, bytes: u32, saved: u32) -> Result<()> {
        (**self).emit_frame_open(bytes, saved)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32, saved: u32) -> Result<()> {
        (**self).emit_frame_close(bytes, saved)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_unary(operation, into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        (**self).emit_memory(helper, destination, source, count)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        (**self).emit_memory_constant(helper, destination, source, bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_vector(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        (**self).emit_atomic(operation, into, base, offset, operand)
    }

    /// Forwards to the value borrowed, so a borrowed machine that spells a
    /// byte shuffle is not answered by the refusing default instead.
    #[inline]
    fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        (**self).emit_shuffle(operation, into, left, right, mask)
    }

    /// Forwards to the value borrowed, so a borrowed machine that spells a
    /// doubled-width sum is not answered by the refusing default instead.
    #[inline]
    fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        (**self).emit_add_wide(
            operation, low, high, left_low, left_high, right_low, right_high,
        )
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        (**self).emit_trap(kind, pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        (**self).emit_return()
    }
}

/// A box walks the program the machine it holds walks.
impl<P: Program + ?Sized, T: Machine<P> + ?Sized> Machine<P> for Box<T> {
    /// Forwarded rather than inherited, so a box holding a machine that takes
    /// a kernel whole does not fall back to the sequential default.
    #[inline]
    fn region(
        &self,
        program: &P,
        record: u32,
        into: &mut [Self::Emit],
    ) -> Result<usize> {
        (**self).region(program, record, into)
    }

    /// Forwards to the value held.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        (**self).upper_bound(program, record)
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

    /// Answers what the machine at one index says of itself.
    ///
    /// A placement is handed these in index order, so the answer at `index` is
    /// what [`crate::placement::Placed::Machine`] carrying that index means.
    /// An index this set does not hold answers the empty capability set, which
    /// no placement chooses; a walk that reads [`Self::COUNT`] never asks.
    fn capabilities(&self, index: u16) -> Capabilities;

    /// Writes one record's bytes for the machine at one index.
    ///
    /// The whole of what a set does. The member is asked how much room its
    /// selection needs, is lent exactly that, selects the record into it, and
    /// writes the bytes; the emit type never leaves the member, which is what
    /// lets unlike machines stand in one collection at all.
    fn region(
        &self,
        index: u16,
        program: &P,
        record: u32,
        into: &mut [u8],
    ) -> Result<usize>;
}

/// The set that holds no machine.
///
/// The unit type again, and the empty set is what it means here: a
/// compilation offering nothing has [`Machines::COUNT`] of zero, so a walk
/// over the set does nothing and a placement is offered nothing to choose.
impl<P: Program + ?Sized> Machines<P> for () {
    /// No machines, so no index names one.
    const COUNT: u16 = 0;

    /// Answers the empty capability set, since there is no machine at any
    /// index to have said otherwise.
    #[inline]
    fn capabilities(&self, _index: u16) -> Capabilities {
        Capabilities::default()
    }

    /// Refuses, because an empty set has no member to direct a record into.
    ///
    /// A refusal and not a zero: a caller that reached here is told by a
    /// placement to put a record somewhere, and there is nowhere.
    #[inline]
    fn region(
        &self,
        index: u16,
        _program: &P,
        _record: u32,
        _into: &mut [u8],
    ) -> Result<usize> {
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
fn written_through<P, M>(
    machine: &M,
    program: &P,
    record: u32,
    into: &mut [u8],
) -> Result<usize>
where
    P: Program + ?Sized,
    M: Machine<P> + ?Sized,
{
    let bound = machine.upper_bound(program, record);
    let mut emits = vec![M::Emit::default(); bound];
    let selected = machine.region(program, record, &mut emits)?;
    let Some(selected) = emits.get(..selected) else {
        refuse!(
            InvalidData,
            "a machine selected more than the {bound} emits it said record \
             {record} would take"
        )
    };
    machine.finish(selected, into)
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

            /// Answers the member at `index`, or the empty set where the
            /// tuple has no such member.
            #[inline]
            fn capabilities(&self, index: u16) -> Capabilities {
                match index {
                    $($index => Environment::capabilities(&self.$index),)+
                    _ => Capabilities::default(),
                }
            }

            /// Directs the record into the member at `index`.
            #[inline]
            fn region(
                &self,
                index: u16,
                program: &P,
                record: u32,
                into: &mut [u8],
            ) -> Result<usize> {
                match index {
                    $($index => written_through(
                        &self.$index,
                        program,
                        record,
                        into,
                    ),)+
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
