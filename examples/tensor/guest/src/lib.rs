//! Tensor kernels, network workloads and portable transcendentals.
//!
//! [`kernels`] holds five tensor kernels over generated matrices, cubes and
//! hypercubes, [`network`] a residual SwiGLU classifier and one cached
//! grouped-query attention step over generated weights, and [`elementary`]
//! the transcendentals both compute with core arithmetic. With `works`, the
//! guest publishes one work per workload under the `tensor` namespace; each
//! work reads its seed through a black box, so every target computes the
//! whole workload, and the runtime places each work on the machine it
//! chooses. The grid works cross each workload with its element types,
//! shapes, sizes, alignments, repetitions and stages.

#![cfg_attr(
    feature = "works",
    feature(macro_metavar_expr_concat, type_alias_impl_trait)
)]
#![feature(adt_const_params)]
#![feature(core_float_math)]
#![no_std]

extern crate alloc;

pub mod consts;
pub mod elementary;
#[cfg(feature = "works")]
mod grid;
pub mod kernels;
pub mod network;

#[cfg(feature = "works")]
use core::hint::black_box;

#[cfg(feature = "works")]
use wasm_direct_core::{export, result::Result};

#[cfg(feature = "works")]
use self::consts::{ELEMENTARY_ARGUMENT, SEED};

/// `tensor/matmul`: the tiled matrix product total of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "matmul")]
pub async fn matmul() -> Result<()> {
    black_box(kernels::seeded_matmul(black_box(SEED)));
    Ok(())
}

/// `tensor/fused`: the fused arithmetic total of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "fused")]
pub async fn fused() -> Result<()> {
    black_box(kernels::seeded_fused(black_box(SEED)));
    Ok(())
}

/// `tensor/dot`: the dot product of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "dot")]
pub async fn dot() -> Result<()> {
    black_box(kernels::seeded_dot(black_box(SEED)));
    Ok(())
}

/// `tensor/cube`: the cube reduction of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "cube")]
pub async fn cube() -> Result<()> {
    black_box(kernels::seeded_cube(black_box(SEED)));
    Ok(())
}

/// `tensor/hypercube`: the permuted hypercube reduction of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "hypercube")]
pub async fn hypercube() -> Result<()> {
    black_box(kernels::seeded_hypercube(black_box(SEED)));
    Ok(())
}

/// `tensor/swiglu`: the class of the SwiGLU classifier over the input of
/// the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "swiglu")]
pub async fn swiglu() -> Result<()> {
    black_box(network::seeded_swiglu(black_box(SEED)));
    Ok(())
}

/// `tensor/attention`: the bits of the attention output sum of the seed.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "attention")]
pub async fn attention() -> Result<()> {
    black_box(network::seeded_attention(black_box(SEED)));
    Ok(())
}

/// `tensor/elementary`: the five transcendentals at one argument.
#[cfg(feature = "works")]
#[export(namespace = "tensor", name = "elementary")]
pub async fn elementary() -> Result<()> {
    black_box(elementary::combined(black_box(ELEMENTARY_ARGUMENT)));
    Ok(())
}
