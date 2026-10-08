//! The half of a machine that is state rather than emission.
//!
//! A machine answers two different questions. One half is a running guest (the
//! memory it addresses, the registers it holds, entering a body, and reaching
//! the host), and the other half is writing instructions. This trait is the
//! first half under its own name, and [`crate::machine::Machine`] is this trait
//! plus the second.
//!
//! A backend written against [`Environment`] *cannot* emit, because there is
//! no `emit_*` in scope for it to call, and a reader sees that from the
//! signature instead of by auditing the body. That is the whole reason the
//! name exists: an interpreter reads a step and performs it, and the type it
//! is handed says so.
//!
//! # Why this is the supertrait and not a view of `Machine`
//!
//! The direction is `Machine: Environment` and not the reverse. A machine that
//! only selected and finished would be a `&self` interface, and no signature on
//! it could hand out linear memory; the state would then have nowhere to live
//! and every implementor would have to be written twice. With the state as the
//! supertrait, a machine is an environment that also emits, `capabilities` is
//! declared here and inherited there (declaring it on both would make every
//! call site ambiguous), and an interpreting backend names this trait alone.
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
/// Two open integers stood side by side, and a call that handed the length
/// where the address belongs compiled at every one of the six frames that
/// declare or forward these two methods. The widths differ today and that is
/// not what keeps them apart: a `u64` address and a `usize` length are both
/// numbers a caller holds, and the conversion between them is one the caller
/// writes anyway.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ranged {
    /// The guest address the range begins at.
    pub at: u64,

    /// How many bytes it covers from there.
    pub len: usize,
}

/// One host call, whole: which one, what it is handed, and where it answers.
///
/// The two slices are the same element type and differ only in whether they
/// are held mutably, so a call that swapped them was refused by a borrow rule
/// and not by anything that says which is which. Named, the reading side and
/// the writing side are told apart on the page.
#[derive(Debug)]
pub struct Calling<'a> {
    /// Which host call the guest syscall names.
    pub ordinal: u32,

    /// What the guest handed over.
    pub arguments: &'a [u64],

    /// Where the answer is written, so an environment without a heap can
    /// serve one.
    pub answers: &'a mut [u64],
}

/// A guest's vector register file, and the width of one of its registers.
///
/// The third file [`::polyasm_format::bank::Bank`] names, and the one that
/// cannot be a `&mut [u64]` the way the other two are: a vector register is
/// sixteen, thirty-two or sixty-four bytes wide, so the element a slice of the
/// file would carry is not a word and its width is the machine's own property.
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
/// The bytes and the width stood as two parameters, and the two are the whole
/// content of the type they build: a caller holding them apart is a caller
/// that can hand them over in an order, and this is the type that gives the
/// order a name instead. [`Vectors::try_whole_registers`] is what turns one
/// of these into a file, and it is the only thing that does.
#[derive(Debug)]
pub struct VectorFile<'a> {
    /// Every register's bytes, laid end to end.
    pub file: &'a mut [u8],

    /// How many bytes one register carries.
    pub width: NonZeroUsize,
}

impl<'a> Vectors<'a> {
    /// Reads a file of `width`-byte registers out of `file`, or refuses.
    ///
    /// The refusal is what makes the two numbers one statement. A `file` whose
    /// length is no whole multiple of `width` has a final register that runs
    /// off its end, and every answer this could give about that register is a
    /// wrong one: a short slice would let a machine read fewer bytes than the
    /// opcode moves, and rounding the count down would silently shrink the
    /// file a machine declared. So it is refused here, once, and the accessors
    /// below never have to say it again.
    ///
    /// A zero-length `file` is accepted and is a file of no registers, which
    /// is what a machine carrying the vector bank with nothing in it holds.
    /// That is a different answer from [`Environment::vectors`] naming no file
    /// at all, and the two stay different: this one has a width and refuses
    /// every register as out of range, and the other refuses every vector step
    /// by name.
    #[inline]
    pub fn try_whole_registers(file: VectorFile<'a>) -> Option<Self> {
        let VectorFile { file, width } = file;
        (file.len() % width.get() == 0).then_some(Self { file, width })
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
    /// Checked throughout, so a register number a decode could hold answers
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
    /// Answers what this environment can do.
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
    /// execution stack at the top of what a guest can name and the linear
    /// memory at the bottom, and the two are separate allocations: the
    /// address is not an offset into either one until it has been decided
    /// which of them it belongs to. An environment that answers `linear`
    /// alone leaves that decision to its reader, and a reader that indexes
    /// the linear slice by the address refuses every stack access there is —
    /// which is every prologue of every body, so nothing runs at all.
    ///
    /// The default is that decision made the only way an environment with one
    /// extent can make it, so an environment that carries no private stack
    /// keeps exactly the meaning it had. An environment that carries one
    /// states it here.
    ///
    /// Nothing where the range is not wholly inside an extent this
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

    /// Lends one validated packet context independently of guest memory.
    ///
    /// Absence means this environment has no context with the requested
    /// address. It is a context lookup failure, not a packet read range
    /// failure. A machine validates the context before executing packet rows.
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
    /// naming a floating slot refuses by name rather than reading the integer
    /// file at the same number: the two files are separate, and a reader that
    /// took one for the other would answer whatever the integer register
    /// beside it happened to hold.
    ///
    /// An `Option` and never an empty slice, because a machine whose floating
    /// file is genuinely zero registers wide and one that has no floating file
    /// at all are different things, and a walk has to be able to tell a
    /// refusal from a register that is out of range.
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
    /// refuses by name where it is absent, exactly as it does for a floating
    /// slot, and never out of the integer file at the same number.
    ///
    /// An `Option` for the reason [`Environment::floats`] is one: a machine
    /// carrying the vector bank with no register in it and a machine carrying
    /// no vector bank at all are different, and a walk has to be able to tell
    /// a refusal from a register that is out of range.
    ///
    /// The default is absence, so an environment that names no vector file
    /// keeps the meaning it carries.
    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        None
    }

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Runs a proved record on a placed accelerator at an ordinary call site.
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
    /// lends no such host refuses the row by name.
    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        _operand: u64,
    ) -> Result<u64> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "`{opcode:?}` requires the runtime-work host, which this \
             environment does not carry"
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
    /// environment without a heap can serve one.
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
    /// walking finds nothing it may use and takes its most conservative path.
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
    /// reached through a borrow would be refused by name while the same step
    /// on the value itself ran. A default that is a legitimate answer is one
    /// a forwarding implementation can never leave alone.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// How many bytes one register of the file these tests lend carries.
    const WIDTH: usize = 16;

    /// An environment that carries all three files.
    struct Lent {
        floats: [u64; 4],
        registers: [u64; 4],
        vectors: [u8; WIDTH * 4],
    }

    /// Written out because an array this wide names no `Default` of its own.
    impl Default for Lent {
        fn default() -> Self {
            Self {
                floats: [0; 4],
                registers: [0; 4],
                vectors: [0; WIDTH * 4],
            }
        }
    }

    impl Environment for Lent {
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        fn linear(&mut self) -> &mut [u8] {
            &mut []
        }

        fn registers(&mut self) -> &mut [u64] {
            &mut self.registers
        }

        fn floats(&mut self) -> Option<&mut [u64]> {
            Some(&mut self.floats)
        }

        fn vectors(&mut self) -> Option<Vectors<'_>> {
            Vectors::try_whole_registers(VectorFile {
                file: &mut self.vectors,
                width: width(),
            })
        }

        fn enter(&mut self, _record: u32) -> Result<u32> {
            Ok(0)
        }

        fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
            Ok(0)
        }
    }

    /// The width these tests lend, as the type the file takes.
    fn width() -> NonZeroUsize {
        match NonZeroUsize::new(WIDTH) {
            Some(width) => width,
            None => unreachable!(),
        }
    }

    /// A borrow and a box answer the files the value they carry answers.
    ///
    /// The two forwarding implementations inherit every method they leave
    /// alone, and the defaults for the two optional files are *absence*, which
    /// is itself a legitimate answer. So a forwarding
    /// implementation that omits them compiles, passes every test that names
    /// the value directly, and answers "this machine has no floating file"
    /// for a machine that has one. This is what costs that omission a
    /// failure, and it is checked through the trait so no call site is
    /// resolving the method on the inner value by deref.
    #[test]
    fn a_forwarding_environment_answers_the_files_it_forwards_to() {
        fn files<E: Environment + ?Sized>(
            environment: &mut E,
        ) -> (usize, Option<usize>, Option<usize>) {
            (
                environment.registers().len(),
                environment.floats().map(|file| file.len()),
                environment.vectors().map(|file| file.count()),
            )
        }

        let mut lent = Lent::default();
        let direct = files(&mut lent);
        assert_eq!(direct, (4, Some(4), Some(4)));

        let mut borrowed: &mut Lent = &mut lent;
        assert_eq!(files(&mut borrowed), direct, "a borrow lost a file");

        let mut boxed: Box<dyn Environment> = Box::new(Lent::default());
        assert_eq!(files(&mut boxed), direct, "a box lost a file");
    }

    /// An environment that names no file answers nothing for all three.
    ///
    /// The unit type is the whole of that statement, and the point is that
    /// absence survives: nothing here turns a missing file into an empty one.
    #[test]
    fn the_environment_that_holds_nothing_names_no_file_at_all() {
        let mut nothing = ();
        assert_eq!(nothing.registers().len(), 0);
        assert!(nothing.floats().is_none());
        assert!(nothing.vectors().is_none());
    }

    /// A file of no registers is a file, and refuses every register.
    ///
    /// This is the distinction the `Option` exists to carry. An environment
    /// that answers this and one that answers nothing at all are different,
    /// and a walk reading a vector slot tells them apart: one refuses the
    /// register as out of range and the other refuses the step by name.
    #[test]
    fn a_file_of_no_registers_is_not_the_absence_of_a_file() {
        let mut empty: [u8; 0] = [];
        let file = Vectors::try_whole_registers(VectorFile {
            file: &mut empty,
            width: width(),
        })
        .expect("a whole multiple");
        assert_eq!(file.count(), 0);
        assert_eq!(file.width(), width());
        assert!(file.read(0).is_none());
    }

    /// A file whose length is no whole multiple of its width is refused.
    ///
    /// The two numbers are one statement, and this is where they are held to
    /// each other. Accepting it would leave a last register running off the
    /// end of the bytes, and every answer about that register is wrong.
    #[test]
    fn a_file_that_does_not_divide_into_registers_is_refused() {
        let mut ragged = [0u8; WIDTH + 1];
        assert!(
            Vectors::try_whole_registers(VectorFile {
                file: &mut ragged,
                width: width(),
            })
            .is_none()
        );
    }

    /// A register past the end answers nothing, and no arithmetic wraps.
    ///
    /// The largest register number a decode could carry multiplied by any
    /// width overflows, and an unchecked span would wrap to a low address and
    /// answer some other register's bytes. So the whole span is checked and
    /// the answer is absence.
    #[test]
    fn a_register_past_the_file_answers_nothing_rather_than_wrapping() {
        let mut bytes = [0u8; WIDTH * 2];
        let mut file = Vectors::try_whole_registers(VectorFile {
            file: &mut bytes,
            width: width(),
        })
        .expect("a whole multiple");
        assert_eq!(file.read(1).map(<[u8]>::len), Some(WIDTH));
        assert!(file.read(2).is_none());
        assert!(file.read(usize::MAX).is_none());
        assert!(file.write(usize::MAX).is_none());
    }

    /// What one register is written is what that register reads back, and
    /// nothing beside it moves.
    #[test]
    fn a_written_register_reads_back_and_leaves_its_neighbours_alone() {
        let mut bytes = [0u8; WIDTH * 3];
        let mut file = Vectors::try_whole_registers(VectorFile {
            file: &mut bytes,
            width: width(),
        })
        .expect("a whole multiple");
        let written = file.write(1).expect("register one is in range");
        for (at, cell) in written.iter_mut().enumerate() {
            *cell = u8::try_from(at).unwrap_or(u8::MAX);
        }

        assert_eq!(
            file.read(1).and_then(|bytes| bytes.first().copied()),
            Some(0)
        );
        assert_eq!(
            file.read(1).and_then(|bytes| bytes.last().copied()),
            Some(15)
        );
        assert_eq!(file.read(0), Some([0u8; WIDTH].as_slice()));
        assert_eq!(file.read(2), Some([0u8; WIDTH].as_slice()));
    }
}
