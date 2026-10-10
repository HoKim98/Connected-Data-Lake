//! The identity path, and what it costs to have one.
//!
//! This crate's target is the instruction set its input is expressed in, so
//! the pairing of a PolyASM frontend with this machine is the one case where
//! a compilation has nothing to do. The design names that case as the measure
//! of whether the IR boundary carries the whole program and no summary of
//! it: the identity pairing passes every instruction through as it came.
//!
//! [`::polyasm_format::ir::Program::encoded`] is the whole of the escape
//! hatch: bytes in, the same bytes out, zero records walked and zero
//! instructions spelled.
//!
//! # The road inside the machine
//!
//! [`::polytime_core::machine::Machine::region`] takes the program, so the
//! machine takes the road from inside: [`crate::emit::PolyasmMachine`]
//! overrides `region` and, for a program that [`passes_through`], selects
//! each step as the instruction its own operands spell, keeping the spelling
//! its frontend chose.

use ::polyasm_format::ir::Program;

/// Answers whether one program passes through unchanged.
///
/// Asked before a walk is planned, so a caller chooses a road up front. It is
/// a question about the program alone, which is why it takes the program
/// alone.
#[inline]
pub(crate) fn passes_through<P>(program: &P) -> bool
where
    P: Program + ?Sized,
{
    program.encoded().is_some()
}
