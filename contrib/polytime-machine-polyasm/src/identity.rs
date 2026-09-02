//! The identity path, and what it costs to have one.
//!
//! This crate's target is the instruction set its input is expressed in, so
//! the pairing of a PolyASM frontend with this machine is the one case where
//! a compilation has nothing to do. The design names that case as the test of
//! whether the IR boundary carries the whole program rather than a summary of
//! it: if the identity pairing has to destructure every instruction and
//! rebuild it, something was lost on the way in.
//!
//! [`::polyasm_format::ir::Program::encoded`] is the whole of the escape
//! hatch, and [`identity`] is the whole of the road it opens: bytes in, the
//! same bytes out, no record walked and no instruction spelled.
//!
//! # Why this is a function and not a `Machine` method
//!
//! It cannot be one. [`::polytime_core::machine::Machine`] as this tree
//! spells it is directed one instruction at a time -- `open`, a family of
//! `emit_*`, `close` -- and no method on it is handed the program. A machine
//! therefore cannot ask whether the thing being compiled still has its bytes,
//! and the identity path cannot be taken from inside one. Whoever holds the
//! [`::polyasm_format::ir::Program`] takes it, which is the backend, and this
//! is the function it calls.
//!
//! That is worth stating plainly rather than working around: the design's
//! `Machine` hands the program to the machine and this one does not, and the
//! identity path is exactly where the difference shows.

use ::polyasm_format::ir::Program;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

/// Copies one program's canonical container through, unchanged.
///
/// Answers how many bytes were written. A program that has no bytes -- one
/// built from a syntax tree, or one a plugin rewrote and nothing re-encoded
/// -- is refused here rather than quietly walked, because a caller reaching
/// for the identity path is asking for the bytes and not for an equivalent
/// image: only the bytes are byte-for-byte what the frontend produced.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polyasm_identity",
    level = tracing::Level::INFO,
    skip(program, into),
    err(Display),
))]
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
            "a container of {} bytes was passed through {}",
            encoded.len(),
            into.len()
        )
    };
    slot.copy_from_slice(encoded);
    Ok(encoded.len())
}

/// Answers whether one program can be passed through unchanged.
///
/// Asked before a walk is planned rather than discovered when the copy is
/// attempted, so a caller chooses a road instead of trying one and falling
/// back. It is a question about the program and not about this machine, which
/// is why it takes no machine.
#[inline]
pub fn passes_through<P>(program: &P) -> bool
where
    P: Program + ?Sized,
{
    program.encoded().is_some()
}
