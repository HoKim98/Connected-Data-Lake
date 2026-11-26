//! The dense extension instruction set of PolyASM: the operators of the
//! framework operator module of wasm-direct-core over strided tensors of
//! every encoding it reads, the product of two matrices first.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions and the vector
//! set, is its fallback: a machine spells each function it accelerates with an
//! engine of its own and every other one through that body. A machine that
//! accelerates this set spells an engine for every [`Name`].

#![expect(
    clippy::as_conversions,
    reason = "the encodings convert as the framework operator module of \
              wasm-direct-core converts them, with `as`"
)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(adt_const_params)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(core_float_math)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod consts;

mod broadcasts;
mod cats;
mod copies;
mod fills;
mod folds;
mod integral;
mod intrinsics;
#[cfg(feature = "alloc")]
mod layers;
mod layout;
mod maps;
mod normalizes;
mod products;
mod puts;
mod selects;
mod takes;
mod zips;

pub use self::broadcasts::Broadcasts;
pub use self::cats::Cats;
pub use self::copies::Copies;
pub use self::fills::Fills;
pub use self::folds::Folds;
pub use self::integral::Integral;
pub use self::intrinsics::{Name, Operand};
#[cfg(feature = "alloc")]
pub use self::layers::Layers;
#[cfg(feature = "alloc")]
pub use self::layout::Tensor;
pub use self::layout::{Held, Layout};
pub use self::maps::Maps;
pub use self::normalizes::Normalizes;
pub use self::products::Products;
pub use self::puts::Puts;
pub use self::selects::Selects;
pub use self::takes::Takes;
pub use self::zips::Zips;
