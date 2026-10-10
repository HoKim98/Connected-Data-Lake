//! The half of a machine that is state rather than emission.
//!
//! A machine answers two different questions. One half is a running guest (the
//! memory it addresses, the registers it holds, entering a body, and reaching
//! the host), and the other half is writing instructions. This trait is the
//! first half under its own name, and [`crate::machine::Machine`] is this trait
//! plus the second.
//!
//! A backend written against [`Environment`] emits nothing, because its scope
//! holds no `emit_*` to call, and a reader sees that from the signature
//! instead of by auditing the body. That is the whole reason the name exists:
//! an interpreter reads a step and performs it, and the type it is handed says
//! so.
//!
//! # Why this is the supertrait rather than a view of `Machine`
//!
//! The direction is `Machine: Environment` rather than the reverse. A machine
//! that only selected and finished would be a `&self` interface, and a `&self`
//! signature lends out no mutable linear memory; the state would then have
//! nowhere to live and every implementor would be written twice. With the state
//! as the supertrait, a machine is an environment that also emits,
//! `capabilities` is declared here and inherited there (declaring it on both
//! would make every call site ambiguous), and an interpreting backend names
//! this trait alone.
//!
//! [`Environment::registers`] answers a slice, and no fixed-size array,
//! because the width is a property of the machine and
//! [`crate::machine::Machine::REGISTERS`] is the single statement of it. An
//! environment that is no machine at all (a stepper holding its own file) still
//! answers the file it has, and a caller that needs the width asks the machine
//! for it.

use ::alloc::boxed::Box;
use ::core::num::NonZeroUsize;

use crate::{Result, capability::Capabilities};

/// One range of guest bytes, named by where it starts and how far it runs.
///
/// Two bare integers side by side let a call that hands the length where the
/// address belongs compile at every frame that declares or forwards these two
/// methods. The name keeps them apart rather than the width: a `u64` address
/// and a `usize` length are both numbers a caller holds, and the conversion
/// between them is one the caller writes anyway.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ranged {
    /// The guest address the range begins at.
    pub at: u64,

    /// How many bytes it covers from there.
    pub len: usize,
}

/// One host call, whole: which one, what it is handed, and where it answers.
///
/// The two slices share one element type and differ only in whether they are
/// held mutably, so a borrow rule alone would stop a call that swapped them.
/// Named, the reading side and the writing side are told apart on the page.
#[derive(Debug)]
pub struct Calling<'a> {
    /// Which host call the guest syscall names.
    pub ordinal: u32,

    /// What the guest handed over.
    pub arguments: &'a [u64],

    /// Where the answer is written, so an environment without a heap serves
    /// one.
    pub answers: &'a mut [u64],
}

/// A guest's vector register file, and the width of one of its registers.
///
/// The third file [`::polyasm_format::bank::Bank`] names, and the one that
/// needs a shape beside the `&mut [u64]` the other two are: a vector register
/// is sixteen, thirty-two or sixty-four bytes wide, so the element a slice of
/// the file would carry is wider than a word and its width is the machine's
/// own property.
/// A pair of accessors, one answering the bytes and one answering the width,
/// would let a machine state two numbers that disagree; this carries both, and
/// [`Vectors::try_whole_registers`] is the one place they are held to each
/// other.
///
/// The bytes are the whole file laid end to end, register zero first, each
/// register [`Vectors::width`] bytes wide and little end first, which is the
/// order every PolyASM vector access moves them in.
#[derive(Debug)]
pub struct Vectors<'a> {
    /// Every register's bytes, laid end to end.
    file: &'a mut [u8],

    /// How many bytes one register carries.
    width: NonZeroUsize,
}

/// A vector register file offered for checking, before it is one.
///
/// The bytes and the width are the whole content of the type they build: a
/// caller holding them apart hands them over in some order, and this type
/// gives that order a name instead. [`Vectors::try_whole_registers`] alone
/// turns one of these into a file.
#[derive(Debug)]
pub struct VectorFile<'a> {
    /// Every register's bytes, laid end to end.
    pub file: &'a mut [u8],

    /// How many bytes one register carries.
    pub width: NonZeroUsize,
}

impl<'a> Vectors<'a> {
    /// Reads a file of `width`-byte registers out of `file`, or stops.
    ///
    /// The stop is what makes the two numbers one statement. A `file` whose
    /// length is no whole multiple of `width` has a final register that runs
    /// off its end, and every answer this would give about that register is a
    /// wrong one: a short slice would let a machine read fewer bytes than the
    /// opcode moves, and rounding the count down would silently shrink the
    /// file a machine declared. So it is stopped here, once, and the accessors
    /// below rely on it.
    ///
    /// A zero-length `file` is accepted and is a file of no registers, which
    /// is what a machine carrying the vector bank with nothing in it holds.
    /// That is a different answer from [`Environment::vectors`] naming no file
    /// at all, and the two stay different: this one has a width and stops
    /// every register as out of range, and the other stops every vector step
    /// by name.
    #[inline]
    pub fn try_whole_registers(file: VectorFile<'a>) -> Option<Self> {
        let VectorFile { file, width } = file;
        (file.len() % width == 0).then_some(Self { file, width })
    }

    /// Answers how many registers this file carries.
    #[inline]
    pub const fn count(&self) -> usize {
        self.file.len() / self.width.get()
    }

    /// Answers one register's bytes, or nothing where the file is narrower.
    #[inline]
    pub fn read(&self, register: usize) -> Option<&[u8]> {
        self.file.get(self.span(register)?)
    }

    /// Answers where one register's bytes begin and end.
    ///
    /// Checked throughout, so every register number a decode holds answers
    /// nothing here rather than forming a span that wraps.
    #[inline]
    fn span(&self, register: usize) -> Option<::core::ops::Range<usize>> {
        let width = self.width.get();
        let start = register.checked_mul(width)?;
        Some(start..start.checked_add(width)?)
    }

    /// Answers how many bytes one register carries.
    #[inline]
    pub const fn width(&self) -> NonZeroUsize {
        self.width
    }

    /// Borrows one register's bytes to be written, or answers nothing.
    #[inline]
    pub fn write(&mut self, register: usize) -> Option<&mut [u8]> {
        let span = self.span(register)?;
        self.file.get_mut(span)
    }
}

/// Where a guest's state lives while it runs.
pub trait Environment {
    /// Answers the capabilities this environment carries.
    ///
    /// Declared here and nowhere else. A machine inherits it, so a backend
    /// that reads capabilities before it walks asks the same method whether it
    /// holds a machine or only an environment, and no call site has two
    /// candidates to choose between.
    fn capabilities(&self) -> Capabilities;

    /// Answers the linear memory the guest addresses.
    fn linear(&mut self) -> &mut [u8];

    /// Answers the `len` bytes one guest address names, wherever they live.
    ///
    /// A guest addresses more than one extent. PolyASM puts the private
    /// execution stack at the top of what a guest addresses and the linear
    /// memory at the bottom, and the two are separate allocations: the
    /// address becomes an offset into one of them once it is decided which
    /// of them it belongs to. An environment that answers `linear`
    /// alone leaves that decision to its reader, and a reader that indexes
    /// the linear slice by the address stops every stack access there is —
    /// which is every prologue of every body, so nothing runs at all.
    ///
    /// The default makes that decision the one way an environment with one
    /// extent makes it, so an environment that carries no private stack
    /// keeps exactly the meaning it had. An environment that carries one
    /// states it here.
    ///
    /// Nothing unless the range lies wholly inside one extent this
    /// environment lends, which is what a caller reads as out of bounds.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let Ranged { at, len } = ranged;
        let linear = self.linear();
        let start = usize::try_from(at).ok()?;
        let end = start.checked_add(len)?;
        linear.get(start..end)
    }

    /// Mutably answers the `len` bytes one guest address names.
    ///
    /// The writing half of [`Environment::read_at`], and absent for the same
    /// reasons.
    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        let linear = self.linear();
        let start = usize::try_from(at).ok()?;
        let end = start.checked_add(len)?;
        linear.get_mut(start..end)
    }

    /// Lends one checked packet context apart from guest memory.
    ///
    /// Absence means this environment has no context with the requested
    /// address. It is a context lookup failure, apart from a packet read range
    /// failure. A machine checks the context before executing packet rows.
    #[inline]
    fn packet(
        &mut self,
        _lookup: crate::packet::Lookup,
    ) -> Option<crate::packet::Context<'_>> {
        None
    }

    /// Answers the guest register file.
    ///
    /// A slice, because the width is the machine's property and
    /// [`crate::machine::Machine::REGISTERS`] is where it is stated. Spelling
    /// it as an array here would put the same number in two places and let
    /// them disagree.
    fn registers(&mut self) -> &mut [u64];

    /// Answers the guest's floating register file, where it carries one.
    ///
    /// PolyASM names two files and
    /// [`::polyasm_format::executable::Opcode::banks`] states, slot by slot,
    /// which of the two each operand comes from. An environment that carries
    /// only the integer file answers nothing here, and a walk over a step
    /// naming a floating slot stops by name rather than reading the integer
    /// file at the same number: the two files are separate, and a reader that
    /// took one for the other would answer whatever the integer register
    /// beside it happened to hold.
    ///
    /// An `Option` rather than an empty slice, because a machine whose
    /// floating file is genuinely zero registers wide and one that has no
    /// floating file at all are different things, and a walk tells a stop
    /// apart from a register that is out of range.
    ///
    /// The default is absence, so an environment that names no floating file
    /// keeps the meaning it carries.
    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        None
    }

    /// Answers the guest's vector register file, where it carries one.
    ///
    /// The third of the files [`::polyasm_format::bank::Bank`] names, and the
    /// one that needs a shape of its own: a vector register is wider than the
    /// word the other two files are sliced into, so the width is carried
    /// beside the bytes and [`Vectors`] is where the two are held to each
    /// other. A walk over a step naming a vector slot reads it out of this and
    /// stops by name where it is absent, exactly as it does for a floating
    /// slot, and leaves the integer file at the same number alone.
    ///
    /// An `Option` for the reason [`Environment::floats`] is one: a machine
    /// carrying the vector bank with no register in it and a machine carrying
    /// no vector bank at all are different, and a walk tells a stop apart from
    /// a register that is out of range.
    ///
    /// The default is absence, so an environment that names no vector file
    /// keeps the meaning it carries.
    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        None
    }

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Runs a placed record on its accelerator at an ordinary call site.
    /// The host answers `true` only after completing the record and publishing
    /// its writes; the interpreter then resumes after the call.
    #[inline]
    fn offload(&mut self, _record: u32, _source_pc: u32) -> Result<bool> {
        Ok(false)
    }

    /// Performs one runtime-work row: `operand` is the work identity the row
    /// names, where it names one, and the answer is the identity a reading
    /// row writes.
    ///
    /// A work belongs to the host driving the guest, so an environment that
    /// lends no such host stops the row by name.
    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        _operand: u64,
    ) -> Result<u64> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "`{opcode:?}` requires the runtime-work host, and this \
             environment carries none"
        )
    }

    /// Observes one retired step: the record it belongs to and the index of
    /// the step within that record's body.
    ///
    /// Empty by default. The stepping loop is generic over its environment,
    /// so an environment that observes nothing folds the call away and pays
    /// nothing for it; [`crate::observe::Observed`] is the environment that
    /// observes.
    #[inline]
    fn retired(&mut self, _record: u32, _index: u32) {}

    /// Observes the entry into one record, with its arguments in place.
    #[inline]
    fn entered(&mut self, _record: u32) {}

    /// Observes the return out of the innermost entered record.
    #[inline]
    fn returned(&mut self) {}

    /// Answers the host call one guest syscall names.
    ///
    /// The answer is written into `answers` and its length returned, so an
    /// environment without a heap serves one.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize>;
}

/// The environment that holds nothing.
///
/// The unit type is the empty program, the identity of plugin
/// chaining, the placement that moves nothing and the machine that emits
/// nothing; it is this too, so a runtime assembled without an environment
/// names `()`, with no `cfg` asking whether one exists.
impl Environment for () {
    /// The empty capability set, so a backend that reads capabilities before
    /// walking finds nothing to use and takes its most conservative path.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// A zero-length memory, so every guest address is out of bounds. A
    /// nonempty buffer would let a guest's stores appear to succeed.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut []
    }

    /// An empty register file, which is the file of a machine whose
    /// [`crate::machine::Machine::REGISTERS`] is zero.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut []
    }

    /// Answers status zero without running anything.
    ///
    /// This is the one place the absence of a machine is observable: a caller
    /// that entered a record and got a success back has run no guest code.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    /// Writes no answers and reports a length of zero, since there is no host
    /// behind this environment to have answered.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(0)
    }
}

/// An exclusive borrow is the environment it borrows.
///
/// This and the boxed implementation below are what keep `dyn` a means of
/// storage rather than one of passing: a runtime holding unlike environments
/// together stores them as trait objects and still hands each one on by
/// generic parameter.
impl<T: Environment + ?Sized> Environment for &mut T {
    /// Forwards to the value borrowed.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        (**self).capabilities()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        (**self).linear()
    }

    /// Forwards to the value borrowed.
    ///
    /// Written out rather than left to the trait's default, for the reason
    /// [`Environment::floats`] is: the default is one extent, and a borrow
    /// that inherited it would answer the linear memory alone for a value
    /// that lends a private stack beside it.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        (**self).read_at(ranged)
    }

    /// Forwards to the value borrowed, for the reason
    /// [`Environment::read_at`] is forwarded.
    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        (**self).write_at(ranged)
    }

    /// Forwards packet context identity, storage and fragments intact.
    #[inline]
    fn packet(
        &mut self,
        lookup: crate::packet::Lookup,
    ) -> Option<crate::packet::Context<'_>> {
        (**self).packet(lookup)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        (**self).registers()
    }

    /// Forwards to the value borrowed.
    ///
    /// Written out rather than left to the trait's default, because the
    /// default is absence: a borrow that inherited it would answer "no
    /// floating file" for a value that carries one, and every floating step
    /// reached through a borrow would be stopped by name while the same step
    /// on the value itself ran. A default that is a legitimate answer is one
    /// a forwarding implementation always writes out.
    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        (**self).floats()
    }

    /// Forwards to the value borrowed, for the reason [`Environment::floats`]
    /// is forwarded.
    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        (**self).vectors()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value borrowed, for the reason [`Environment::floats`]
    /// is forwarded: the default declines every placed record.
    #[inline]
    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        (**self).offload(record, source_pc)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        (**self).call(calling)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        (**self).runtime_work(opcode, operand)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        (**self).retired(record, index);
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn entered(&mut self, record: u32) {
        (**self).entered(record);
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn returned(&mut self) {
        (**self).returned();
    }
}

/// An owned box is the environment it holds.
///
/// The other half of keeping `dyn` to storage: an environment chosen at run
/// time is held as `Box<dyn Environment>` and still passed on by generic
/// parameter.
impl<T: Environment + ?Sized> Environment for Box<T> {
    /// Forwards to the value held.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        (**self).capabilities()
    }

    /// Forwards to the value held.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        (**self).linear()
    }

    /// Forwards to the value held, for the reason the borrowing
    /// implementation above forwards it.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        (**self).read_at(ranged)
    }

    /// Forwards to the value held, for the reason the borrowing
    /// implementation above forwards it.
    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        (**self).write_at(ranged)
    }

    /// Forwards packet context identity, storage and fragments intact.
    #[inline]
    fn packet(
        &mut self,
        lookup: crate::packet::Lookup,
    ) -> Option<crate::packet::Context<'_>> {
        (**self).packet(lookup)
    }

    /// Forwards to the value held.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        (**self).registers()
    }

    /// Forwards to the value held, for the reason the borrowing
    /// implementation above forwards it.
    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        (**self).floats()
    }

    /// Forwards to the value held, for the reason the borrowing
    /// implementation above forwards it.
    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        (**self).vectors()
    }

    /// Forwards to the value held.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value held, for the reason [`Environment::floats`]
    /// is forwarded: the default declines every placed record.
    #[inline]
    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        (**self).offload(record, source_pc)
    }

    /// Forwards to the value held.
    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        (**self).call(calling)
    }

    /// Forwards to the value held.
    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        (**self).runtime_work(opcode, operand)
    }

    /// Forwards to the value held.
    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        (**self).retired(record, index);
    }

    /// Forwards to the value held.
    #[inline]
    fn entered(&mut self, record: u32) {
        (**self).entered(record);
    }

    /// Forwards to the value held.
    #[inline]
    fn returned(&mut self) {
        (**self).returned();
    }
}
