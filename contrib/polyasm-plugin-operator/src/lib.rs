//! The operator extension instruction set of PolyASM: the fused product and
//! sum, `addcmul`, `addcdiv`, `lerp` and `clamp` over `f32` and `f64`
//! elements.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions and the vector
//! set, is its fallback: a machine spells each function it accelerates with an
//! engine of its own and every other one through that body. Each function
//! writes `count` elements of `y`: element `i` of `a`, `b`, `c` and `y` lies
//! at `i` times its stride in `strides`, and a stride of zero repeats the
//! first element. Every operation rounds once into the element type. A
//! machine that accelerates this set spells an engine for every [`Name`].

#![feature(const_clone)]
#![cfg_attr(bootstrap, allow(dead_code, unused_imports))]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;
mod intrinsics;
mod ternary;

pub use self::intrinsics::Name;
pub use self::ternary::Ternary;
