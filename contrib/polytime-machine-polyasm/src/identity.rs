//! The identity path, and what it costs to have one.
//!
//! This crate's target is the instruction set its input is expressed in, so
//! the pairing of a PolyASM frontend with this machine is the one case where
//! a compilation has nothing to do. The design names that case as the measure
//! of whether the IR boundary carries the whole program and no summary of
//! it: the identity pairing passes every instruction through as it came.
//!
//! [`::polyasm_format::ir::Program::encoded`] is the whole of the escape
//! hatch, and [`identity`] is the whole of the road it opens: bytes in, the
//! same bytes out, zero records walked and zero instructions spelled.
//!
//! # The road inside the machine
//!
//! [`::polytime_core::machine::Machine::region`] takes the program, so the
//! machine takes the road from inside: [`crate::emit::PolyasmMachine`]
//! overrides `region` and, for a program that [`passes_through`], selects
//! each step as the instruction its own operands spell, keeping the spelling
//! its frontend chose. [`identity`] is the same road for a caller holding
//! the program and a byte buffer: it copies the container whole.

use ::polyasm_format::ir::Program;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

/// Copies one program's canonical container through, unchanged.
///
/// Answers how many bytes are written. A program without bytes (one built
/// from a syntax tree, or one a plugin rewrote and left unencoded) ends with
/// an error here, because a caller reaching for the identity path asks for
/// the bytes themselves: the bytes alone are byte-for-byte what the frontend
/// produced.
#[::wasm_direct_core::tracing::instrument(
    name = "polyasm_identity",
    level = Level::INFO,
    err(Display),
)]
pub fn identity<P>(program: &P, into: &mut [u8]) -> Result<usize>
where
    P: Program + ?Sized,
{
    let Some(encoded) = program.encoded() else {
        bail!(
            Unsupported,
            "this program has no container, so there is nothing to pass \
             through"
        )
    };
    let Some(slot) = into.get_mut(..encoded.len()) else {
        bail!(
            OutOfMemory,
            "a container of {} bytes is passed through {}",
            encoded.len(),
            into.len()
        )
    };
    slot.copy_from_slice(encoded);
    Ok(encoded.len())
}

/// Answers whether one program passes through unchanged.
///
/// Asked before a walk is planned, so a caller chooses a road up front. It is
/// a question about the program alone, which is why it takes the program
/// alone.
#[inline]
pub fn passes_through<P>(program: &P) -> bool
where
    P: Program + ?Sized,
{
    program.encoded().is_some()
}
