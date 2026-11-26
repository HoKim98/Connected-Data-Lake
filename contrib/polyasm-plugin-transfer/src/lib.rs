//! The transfer extension instruction set of PolyASM: the moves of the
//! transfer engines of a device. A strided copy moves one fragment of bytes
//! over up to seven loop axes, each axis with its own source and destination
//! stride, so a source stride of zero repeats one block into many places; a
//! gather copies the rows of a table that a slice of indices names into
//! consecutive rows; and a scatter copies consecutive rows into the rows of a
//! table that a slice of indices names.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, through the copy of the memory set, is
//! its fallback: a machine spells each function it accelerates with
//! an engine of its own and every other one through that body. A machine that
//! accelerates this set spells an engine for every [`Name`].
//!
//! The transfer engines of an RNGD card spell this set: a strided copy is one
//! direct DMA descriptor of the Direct Memory Access command of its tensor
//! unit controller, the fragment its first axis and the loop axes its counts
//! and strides; a gather and a scatter are one fragment a row at the address
//! each index names; and the channels carry the same descriptors between the
//! memory of the host and the memory of the card. The other moves of the card
//! spell the memory set, each of the same meaning: the Copy command of its PE
//! queue and the Element Transfer command move one region as the copy of the
//! memory set, a DMA_W descriptor with a source stride of zero the fill, and
//! the Write Word and Read Word management commands one word as a load or a
//! store of the core instructions. The Start, Wait, Interrupt, Load
//! Registers, Set Register and Set Register Immediate commands of the tensor
//! unit controller, the Initialize, Load, Place and Run commands of the PE
//! queue and the health, identity, frequency and window commands of
//! management carry no value of their own: they are the mechanism every
//! instruction of these sets runs through, named in the comment of each.

#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![no_std]

pub mod consts;
mod intrinsics;
mod transfer;

pub use self::intrinsics::{Descriptor, Name};
pub use self::transfer::Transfer;
