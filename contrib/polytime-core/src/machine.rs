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

/// Writes one emission method for every row of the PolyASM registry.
///
/// The registry is handed here whole by
/// [`::polyasm_format::opcode_registry`], and each row's parameter list comes
/// from [`::polyasm_format::operand_signature`], which is the one statement of
/// what operands a row carries. Nothing about an instruction is spelled twice:
/// the method's **name** is the row's name, and its **parameters** are the
/// row's operand signature.
///
/// The rule, stated once here so the crates that answer this trait can read
/// it rather than guess:
///
/// * Every row is a method, and the count of one is the count of the other.
///   A row that named no operand list was a row no step could carry and no
///   machine could be directed, so the rows that named none left the registry
///   rather than being routed around; nothing here subtracts.
/// * Every row's method takes **one** argument, a reference to the row's own
///   operand record from [`::polyasm_format::operands`], whose fields are the
///   operand names. Two `u8` slots side by side cannot be handed each other's
///   value in silence, because neither is written at a position; each is
///   written under its name, and a name that is not the row's does not
///   compile.
/// * No method carries an opcode tag. The row *is* the method, so a machine
///   that spells three of a family and not the fourth says exactly that, and a
///   machine handed a tag it never expected cannot happen.
/// * No method has a default. A default is an answer written by somebody who
///   never saw the machine, and it compiles whether or not the machine was ever
///   asked; required, the compiler names every machine that has not answered,
///   at the moment a row is added.
///
/// # What `$shape` is
///
/// A macro of the caller's naming, handed one row at a time. It is exported
/// because thirteen crates answer this trait and each of them writes one
/// method per row without ever spelling the registry: the row's **name** is
/// the method's, and the row's **operand record** is its one argument. The
/// signature states both, so a consumer states its own shape and never the
/// table:
///
/// ```ignore
/// macro_rules! mine {
///     ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
///         [$($parameter:ident: $kind:ty = $source:tt),*]) => {
///         $($attribute)*
///         fn ${concat(emit_, $name)}(
///             &mut self,
///             operands: &::polyasm_format::operands::carried::$name<'_>,
///         ) -> ::polytime_core::Result<()> {
///             let ::polyasm_format::operands::$name { .. } = *operands;
///             Ok(())
///         }
///     };
/// }
/// macro_rules! rows {
///     ($($row:tt)*) => {
///         ::polytime_core::emitter_methods!([mine] $($row)*);
///     };
/// }
/// ::polyasm_format::opcode_registry!(rows);
/// ```
///
/// `$source` is the field of the step the operand was decoded into, which is
/// what a consumer building a call reads and a consumer declaring a method
/// ignores. `polyasm-format` states the vocabulary.
///
/// The shape is a **bracketed run of tokens** and not one name, so a consumer
/// whose shape macro lives in another module writes `[$crate::rows::mine]`
/// and imports nothing. A name forced every module that expanded the registry
/// to carry its own `use` for the macro it had just written next door, and a
/// `path` fragment cannot be used at all: the transcriber has to write `!`
/// after the shape, and nothing but `tt` may be followed by `!`.
///
/// The shape and the rows cross this door as raw tokens and are parsed once,
/// on the far side. Nothing here reads a row: the registry's columns are
/// [`::polyasm_format::operand_signatures`]'s to name, and a matcher that
/// spelled them here would be a second statement of the row grammar that
/// agreed with the format only for as long as nobody added a column.
#[macro_export]
macro_rules! emitter_methods {
    ($($carried:tt)*) => {
        ::polyasm_format::operand_signatures!($($carried)*);
    };
}

/// Declares the trait's method for one registry row.
///
/// One of the two shapes this crate hands [`emitter_methods`], and the whole
/// of what `polytime-core` says about a row: the name and the types come from
/// the signature and nothing here reads the operand schema, so a schema that
/// gains a slot changes `polyasm-format` and reaches this by expansion.
///
/// The operand names and their types are bound and not written, because the
/// row's record already carries both under those names and a second spelling
/// of them here would be a parameter list again. What is written is the
/// record, reached through [`::polyasm_format::operands::carried`] so that
/// the one row whose landings are a slice and the five hundred that borrow
/// nothing are named the same way.
///
/// It travels by reference. [`OpCode`] is as wide as its widest row, and a
/// record handed over by value copies that width once per instruction of
/// every program this tree compiles; a record is [`Copy`], so a machine that
/// wants a value writes `*operands` and pays for it where it wants it.
///
/// The attributes the signature carries are bound and not written: they belong
/// to a body, and a required method has none. [`forwarded_emitter`] writes them
/// where a body stands.
macro_rules! declared_emitter {
    ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        #[doc = concat!(
            "Directs the registry row spelled `", stringify!($name),
            "`, whose operands it is handed under their own names."
        )]
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()>;
    };
}

/// Forwards the trait's method for one registry row to the machine held.
///
/// A wrapper used to have to write the same row twice — the parameters it
/// declares and the arguments it passes — and the two agreed only for as long
/// as nobody reordered one of them. With the record as the one argument there
/// is nothing to reorder: the wrapper takes what it passes.
macro_rules! forwarded_emitter {
    ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        #[doc = concat!(
            "Forwards the registry row spelled `", stringify!($name),
            "` to the machine held."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            (**self).${concat(emit_, $name)}(operands)
        }
    };
}

/// Hands the registry to [`emitter_methods`] as declarations.
///
/// A callback of its own because [`::polyasm_format::opcode_registry`] names
/// the macro it hands the rows to and hands it nothing else, so which shape
/// each row is written in has to be carried by which callback is named.
macro_rules! declared_emitters {
    ($($rows:tt)*) => {
        $crate::emitter_methods!([declared_emitter] $($rows)*);
    };
}

/// Hands the registry to [`emitter_methods`] as forwarding bodies.
macro_rules! forwarded_emitters {
    ($($rows:tt)*) => {
        $crate::emitter_methods!([forwarded_emitter] $($rows)*);
    };
}

/// Carries one registry row from the format's own distribution to this
/// trait's method for that row.
///
/// Each body knows which row it is before it runs and calls that row's
/// method. Nothing is asked, because nothing was given up: the row's identity
/// arrives as the variant that reached this body and leaves as the method it
/// names.
macro_rules! distributing_emitter {
    ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        #[doc = concat!(
            "Carries the registry row spelled `", stringify!($name),
            "` to the machine's own method for it."
        )]
        $($attribute)*
        fn $name(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Self::Answer {
            self.machine.${concat(emit_, $name)}(operands)
        }
    };
}

/// Hands the registry to [`emitter_methods`] as carrying bodies.
macro_rules! distributing_emitters {
    ($($rows:tt)*) => {
        $crate::emitter_methods!([distributing_emitter] $($rows)*);
    };
}

/// The token that keeps the distribution out of a machine's reach.
mod private {
    use ::polyasm_format::operands::OpCode;

    /// What [`super::Emitter::distribute`] is asked with, constructible
    /// nowhere else.
    ///
    /// A machine in another crate cannot name this type, so it can neither
    /// call that method nor write an implementation of it the trait would
    /// reach. That is what makes "no machine writes its own distribution" a
    /// fact the compiler holds rather than a rule somebody remembers.
    ///
    /// The seal is the argument itself rather than a token beside one. A
    /// separate token made the distribution a two-slot frame whose second
    /// slot carried no value, and an unnameable argument closes the method
    /// exactly as an unnameable token did while leaving one slot that means
    /// something.
    pub struct Distributed<'a, 'code> {
        /// The step being handed to its row's method.
        pub opcode: &'a OpCode<'code>,
    }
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

/// A machine, wearing the format's own distribution.
///
/// [`Emitter::emit`] has to reach five hundred and fifty methods from one
/// value, and the match that does it is written once, in `polyasm-format`,
/// beside the enum whose variants it is exhaustive over. Naming a second
/// match here would be that same statement written twice, agreeing with the
/// format for exactly as long as nobody added a row.
///
/// So the match is not written again; it is *worn*. This is a machine seen as
/// [`::polyasm_format::operands::Emitter`], whose every method is one row
/// handed to that row's `emit_*`, and [`Emitter::distribute`] hands the
/// instruction to it. A row added to the registry adds an arm to the
/// format's match and a method here, both by expansion.
///
/// It is not a shared body a row leases. A lease is a row giving up which row
/// it is, and a body asking the question back; nothing here asks, because
/// each method was reached by knowing.
struct Distributing<'machine, M: ?Sized> {
    /// The machine the row is carried to.
    machine: &'machine mut M,
}

/// The method names are the registry's own spelling and carry no attribute
/// permitting it, because the naming was permitted where the trait declares
/// them and an implementation inherits that; writing it again here is a
/// permission for a warning that never arrives.
impl<M: Emitter + ?Sized> ::polyasm_format::operands::Emitter
    for Distributing<'_, M>
{
    /// What one emission answers here, which is what a machine answers.
    type Answer = Result<()>;

    ::polyasm_format::opcode_registry!(distributing_emitters);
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
/// The methods named after registry rows are written by [`emitter_methods`]
/// out of the registry itself, so this crate owns no second spelling of the
/// instruction set: a row added to `polyasm-format` adds a method here and
/// names every machine that has yet to answer it. The rest are the directives
/// a backend gives that no row spells: opening a record, marking a landing,
/// and the permissions a walk hands down.
///
/// Method names are the registry's own spelling, prefixed with `emit_`,
/// because `macro_rules` joins two identifiers and re-cases neither:
/// `emit_Xadd32` is the row `Xadd32`, and reading it that way round is the one
/// way to read it.
///
/// No method allocates. A machine can be hardware and hardware has no heap, so
/// every answer is written into a caller's slice and its length returned.
#[allow(non_snake_case)]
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
    fn emit_call_foreign(&mut self, called: Called) -> Result<()>;

    /// Directs the refusal one guard decided on.
    ///
    /// A [`crate::plugin::Guard`] decides whether a site needs one; this
    /// is what the site becomes when it does. Apart from the `Trap` row's own
    /// method, because a guard's refusal is a site the backend decided to
    /// close and never an instruction the program spelled.
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()>;

    ::polyasm_format::opcode_registry!(declared_emitters);

    /// Directs whichever row this instruction is.
    ///
    /// The one call a backend outside an implementation makes. It holds a row
    /// as a value, hands the value over, and never names a row's own method —
    /// so it never has a place to write a branch. The branching happens once,
    /// where the enum is declared, and it is exhaustive there.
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
    /// It is sealed rather than asked for: overriding it means overriding
    /// [`Self::distribute`], whose token is not nameable outside this crate,
    /// so no implementation elsewhere can replace the body.
    ///
    /// `#[inline]` on both halves is what makes the distribution free. A
    /// backend builds `OpCode::Xadd32(..)` and hands it straight over, so the
    /// variant is known where the match is expanded, the branch folds away,
    /// and what is left is the call to that one row's method.
    #[inline]
    fn emit(&mut self, opcode: &OpCode<'_>) -> Result<()> {
        self.distribute(private::Distributed { opcode })
    }

    /// The distribution itself, reachable only from [`Self::emit`].
    ///
    /// Takes an argument no machine outside this crate can name, so a machine
    /// may neither call this nor write an implementation of it the trait uses.
    #[inline]
    fn distribute(
        &mut self,
        distributed: private::Distributed<'_, '_>,
    ) -> Result<()> {
        let private::Distributed { opcode } = distributed;
        ::polyasm_format::operands::Emitter::emit(
            &mut Distributing { machine: self },
            opcode,
        )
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
    fn region(
        &self,
        regioning: Regioning<'_, P, Self::Emit>,
    ) -> Result<usize> {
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

    ::polyasm_format::opcode_registry!(forwarded_emitters);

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
    fn region(
        &self,
        regioning: Regioning<'_, P, Self::Emit>,
    ) -> Result<usize> {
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

    ::polyasm_format::opcode_registry!(forwarded_emitters);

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
    fn region(
        &self,
        regioning: Regioning<'_, P, Self::Emit>,
    ) -> Result<usize> {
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

    use super::{Called, Emitter, Finishing, Selecting, Trapped};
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

    /// One row's body on the machine that says which row it is.
    ///
    /// The body a machine is supposed to write: it spells its own row and
    /// hands nothing to a body shared with another.
    macro_rules! naming_row {
        ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),*]) => {
            $($attribute)*
            fn ${concat(emit_, $name)}(
                &mut self,
                operands: &carried::$name<'_>,
            ) -> Result<()> {
                self.reached.push(Reached {
                    operands: format!("{operands:?}"),
                    row: Opcode::$name,
                });
                Ok(())
            }
        };
    }

    /// One row's body on the machine that gives up which row it is.
    ///
    /// Every row answers as one row. Nothing about the surface says so: the
    /// trait is implemented whole, five hundred and fifty methods exist under
    /// five hundred and fifty names, and a coverage read that walks names
    /// reads this machine and the one above as the same machine.
    macro_rules! forgetting_row {
        ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),*]) => {
            $($attribute)*
            fn ${concat(emit_, $name)}(
                &mut self,
                _operands: &carried::$name<'_>,
            ) -> Result<()> {
                self.reached.push(Reached {
                    operands: String::new(),
                    row: Opcode::Nop,
                });
                Ok(())
            }
        };
    }

    /// One row's body on the machine that refuses every row.
    ///
    /// The second thing a name cannot see. This machine answers no row at all
    /// and its surface is indistinguishable from both machines above.
    macro_rules! refusing_row {
        ([] $name:ident [$($bank:tt)*] [$($attribute:tt)*]
            [$($parameter:ident: $kind:ty = $source:tt),*]) => {
            $($attribute)*
            fn ${concat(emit_, $name)}(
                &mut self,
                _operands: &carried::$name<'_>,
            ) -> Result<()> {
                bail!(Unsupported, "this machine has answered no row")
            }
        };
    }

    /// Hands the registry to [`naming_row`].
    macro_rules! naming_rows {
        ($($rows:tt)*) => {
            $crate::emitter_methods!([naming_row] $($rows)*);
        };
    }

    /// Hands the registry to [`forgetting_row`].
    macro_rules! forgetting_rows {
        ($($rows:tt)*) => {
            $crate::emitter_methods!([forgetting_row] $($rows)*);
        };
    }

    /// Hands the registry to [`refusing_row`].
    macro_rules! refusing_rows {
        ($($rows:tt)*) => {
            $crate::emitter_methods!([refusing_row] $($rows)*);
        };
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

        ::polyasm_format::opcode_registry!(naming_rows);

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
        fn emit_label(&mut self, _step: u32) -> Result<()> {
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

        ::polyasm_format::opcode_registry!(forgetting_rows);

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
        fn emit_label(&mut self, _step: u32) -> Result<()> {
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

        ::polyasm_format::opcode_registry!(refusing_rows);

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
        fn emit_label(&mut self, _step: u32) -> Result<()> {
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
    fn walked() -> ([OpCode<'static>; 7], [Opcode; 7]) {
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
                OpCode::Call(carried::Call { record: 9 }),
                OpCode::Trap(carried::Trap { site: 22 }),
            ],
            [
                Opcode::Nop,
                Opcode::XDiv32S,
                Opcode::XLoad32LeO32,
                Opcode::XLoad32LeG32,
                Opcode::BrTable32,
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
    /// where the enum is declared.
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
