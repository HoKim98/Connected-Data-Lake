//! The half of a machine that is state rather than emission.
//!
//! [`crate::machine::Machine`] answers two different questions with one trait.
//! Four of its methods are about a running guest -- the memory it addresses,
//! the registers it holds, entering a body, and reaching the host -- and the
//! rest are about writing instructions. A compiling backend needs both. An
//! interpreting one needs only the first four, because it issues no directive
//! at all: it reads a step and performs it.
//!
//! This trait is that half, named so that the claim can be checked rather than
//! asserted. A backend written against [`Environment`] *cannot* emit, because
//! there is no `emit_*` in scope for it to call, and a reader can see that
//! from the signature instead of by auditing the body.
//!
//! # Why it is a view and not a supertrait
//!
//! Every machine already implements the whole of
//! [`crate::machine::Machine`], and splitting that trait in two would make
//! every one of them two implementations for no gain to any of them. The
//! blanket implementation below gives the narrower name to everything that has
//! the wider one, at no cost and with nothing to keep in step by hand.
//!
//! It follows that an interpreter takes its environment by generic parameter
//! rather than as `&mut dyn Environment`: `dyn Machine` satisfies this trait,
//! and one trait object does not coerce into another. `&mut M where M:
//! Environment<REGISTERS> + ?Sized` is the spelling that accepts a
//! `&mut dyn Machine` and an environment that is no machine at all, and it
//! stays dynamic in the only sense that matters -- the caller chose the type.

use crate::Result;
use crate::capability::Capabilities;
use crate::machine::Machine;

/// Where a guest's state lives while it runs.
pub trait Environment<const REGISTERS: usize> {
    /// Answers what this environment can do.
    fn capabilities(&self) -> Capabilities;

    /// Answers the linear memory the guest addresses.
    fn linear(&mut self) -> &mut [u8];

    /// Answers the guest register file.
    fn registers(&mut self) -> &mut [u64; REGISTERS];

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Answers the host call one guest syscall names.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize>;
}

impl<const REGISTERS: usize, T> Environment<REGISTERS> for T
where
    T: Machine<REGISTERS> + ?Sized,
{
    /// Forwards to the machine's own answer.
    ///
    /// Spelled `Machine::capabilities(self)` rather than `self.capabilities()`
    /// because the latter resolves back into this very implementation and
    /// recurses forever. Every method below is written the same way for the
    /// same reason.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Machine::capabilities(self)
    }

    /// Forwards to the machine's linear memory unchanged; the environment view
    /// narrows what can be reached, never what it means.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        Machine::linear(self)
    }

    /// Forwards to the machine's register file. `REGISTERS` matches by
    /// construction, since the blanket implementation is parameterised on the
    /// same constant the machine is.
    #[inline]
    fn registers(&mut self) -> &mut [u64; REGISTERS] {
        Machine::registers(self)
    }

    /// Forwards the entry. An interpreting backend reaches a body through this
    /// rather than through the machine, which is what lets it be written
    /// without `emit_*` in scope.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        Machine::enter(self, record)
    }

    /// Forwards the host call, answers buffer and all, so an environment
    /// inherits the machine's no-allocation contract rather than restating
    /// it.
    #[inline]
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        Machine::call(self, ordinal, arguments, answers)
    }
}
