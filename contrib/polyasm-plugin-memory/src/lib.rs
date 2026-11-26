//! The memory extension instruction set of PolyASM: the copy of regions of
//! bytes apart and of regions free to overlap, the fill and the comparison of
//! regions, and the searches of a haystack for one byte, for any of two or
//! three bytes and for a substring, and the fetch of a line of the cache ahead
//! of its reads.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions and the masks
//! of the vector set, is its fallback: a machine spells each function it
//! accelerates with an engine of its own and every other one through that
//! body. A search answers the offset of the first match from the front of
//! its haystack, and a search from the end the offset of the last one. A
//! machine that accelerates this set spells an engine for every [`Name`].
//!
//! The transfer engines of an RNGD card spell the copies and the fill of
//! this set: `copy` is one DMA_W command (TUC opcode 22) a phase whose four
//! operand cells point at one direct descriptor (256 bytes, mode 0) for each
//! engine of the four fused PEs (slots 0 to 3), fragments of up to 8 KiB;
//! `copy_within` takes two such phases through the stage region, so the two
//! regions may overlap; and `fill` one phase from a 4 KiB block of the
//! pattern with a source stride of zero on the loop axis; the Wait command
//! (opcode 17) on the DMA tag closes each phase, and the Copy command of the
//! PE queue and the Element Transfer command move a region of the same
//! meaning. Expected: every byte at its place, bits equal. The comparison,
//! the searches and the fetch keep this body on the host.

#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![no_std]

pub mod consts;
mod intrinsics;
mod memory;

pub use self::intrinsics::Name;
pub use self::memory::Memory;
