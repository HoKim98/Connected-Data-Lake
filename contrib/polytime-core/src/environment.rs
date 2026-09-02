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

use crate::{Result, capability::Capabilities};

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

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Answers the host call one guest syscall names.
    ///
    /// The answer is written into `answers` and its length returned, so an
    /// environment without a heap can serve one.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize>;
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
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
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
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        (**self).registers()
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value borrowed.
    #[inline]
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        (**self).call(ordinal, arguments, answers)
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

    /// Forwards to the value held.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        (**self).registers()
    }

    /// Forwards to the value held.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value held.
    #[inline]
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        (**self).call(ordinal, arguments, answers)
    }
}
