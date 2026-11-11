//! Allocation-free, shape-checked tensor operations for portable kernels.

#[cfg(test)]
mod approx;
pub mod attention;
pub mod block;
pub mod contract;
pub mod decoder;
pub mod element;
pub mod elementary;
pub mod embedding;
pub mod feedforward;
pub mod instruction;
pub mod kernel;
pub mod learning;
pub mod linear;
pub mod mixture;
pub mod neural;
pub mod op;
pub mod quantized;
pub mod sampling;
pub mod shape;
mod storage;
pub mod tensor;
pub mod transformer;
pub mod weights;

pub use crate::consts::math::consts;
