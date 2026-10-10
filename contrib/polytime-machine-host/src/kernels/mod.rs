//! BLAS/LAPACK-style host answers of PolyASM's operator rows.
//!
//! A compiled lane (x86-64, AArch64 and RISC-V machine-host) answers an
//! operator row by entering its host entry
//! `wasm-direct::runtime::polytime::operator::<Row>`, and the host entry
//! answers here: [`execute`] reads the descriptor and runs the row on blocked,
//! vectorised and threaded kernels. Every output bit equals the reference body
//! in `wasm_direct_core::math::kernel`, the record the guest itself carries:
//! each output element meets the same operations in the same order, every
//! binary32 sum stays one chain in ascending index order with each product
//! rounded once, and the parallelism splits independent output elements
//! only. A descriptor outside every kernel's reach (a block-scaled encoding,
//! a mask, a soft-cap, a convolution with a non-finite weight, an operation
//! with no vector road and no scalar road here) takes the reference body
//! itself, so every descriptor answers.
//!
//! | Row | Road |
//! |---|---|
//! | `Gemm` | integer factors into an integer output: exact 64-bit sums per row on the worker threads; a B with block scales, zero points or another encoding decoded once into binary32 (`math::kernel::decode_operand`), then sixteen output columns per register; a column-major B transposed sixteen columns at a time in registers, a row-major B streamed; up to eight rows per pass over B, more rows through packed panels in blocks of six; batches, broadcast and chunks of columns on the worker threads |
//! | `Attend` | per key-value head: query heads against the visible key slots, vector exponential, values against the weights, both through the `Gemm` roads |
//! | `Softmax`, `Normalize`, `Gated`, `MapUnary`, `MapBinary`, `Select` | sixteen lanes per step, the binary64 exponential series over eight lanes, rows on the worker threads |
//! | `Convert`, `Fill`, `Gather`, `Scatter` | block copies of whole runs, sixteen-lane conversions; a dequantising `Convert` decodes its source in chunks on the worker threads |
//! | `GemmGrouped` | the rows routed to each group as one `Gemm` block per group and chunk of columns, slots folded in slot order |
//! | `Convolve` | window columns (channel outer, kernel position inner) against each group's output channels through the `Gemm` roads |
//! | `Reduce`, `TopK`, `Rotate` | one fold per output on the worker threads, one-pass selection, sixteen pairs per step |
//! | `Pool`, `Scan` | one window or one line per output on the worker threads |
//! | `MapTernary` | sixteen lanes per step (fused multiply-add, `addcmul`, `addcdiv`, `lerp`, `clamp`), rows on the worker threads |
//! | `Quantize` | one block of the scale operand per step on the worker threads: its statistics, its scale and zero point, its quantised run |
//! | `Compact` | selected bytes of the mask counted per chunk on the worker threads, each chunk writing its run at the offset the counts before it name |

#![allow(
    clippy::as_conversions,
    reason = "a kernel moves numbers between lane widths, and each cast is \
              the lane conversion the reference body performs"
)]
#![allow(
    clippy::missing_safety_doc,
    reason = "every unsafe kernel entry states its safety terms on the operand \
              bases the descriptor names, beside the entry that resolves them"
)]
#![allow(
    clippy::too_many_arguments,
    reason = "a kernel takes the shape of the row it answers as plain \
              arguments, one per dimension"
)]
#![allow(
    unsafe_op_in_unsafe_fn,
    reason = "a kernel body is one unsafe region over operand bases the \
              caller resolved"
)]

use std::prelude::rust_2024::*;

mod attend;
mod data;
mod element;
mod fold;
mod gemm;
mod grouped;
mod packing;
mod pool;
mod product;
mod rows;
mod view;
#[cfg(target_arch = "x86_64")]
mod x86;

pub use ::wasm_direct_core::math::kernel::OPERANDS;
use ::wasm_direct_core::math::kernel::row;

/// Answers the descriptor `words` over operand bases the caller resolved,
/// and the status word the row writes.
///
/// # Safety
///
/// Every base must point at the element `(0, .., 0)` of its operand in
/// memory that holds every element the operand's extents and strides name,
/// writable for an operand the row writes, for the whole call.
pub unsafe fn execute(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    let answered = match view::Operands::read(words, bases) {
        Some(operands) => unsafe { answer(&operands, words, bases) },
        None => None,
    };
    match answered {
        Some(answer) => answer,
        None => unsafe { reference(words, bases) },
    }
}

/// Answers the descriptor with the reference body alone, the record the
/// guest carries compiled for this host.
///
/// # Safety
///
/// As [`execute`].
pub unsafe fn reference(words: &[u64], bases: &[*mut u8; OPERANDS]) -> u64 {
    unsafe { ::wasm_direct_core::math::kernel::execute(words, bases) }
}

/// Fixes how many threads one row spreads over, ahead of the first row.
///
/// The runner's clap struct holds the count and hands it here; without it,
/// every row spreads over every hardware thread of the host. Answers whether
/// the count took hold.
pub fn set_threads(count: ::core::num::NonZeroUsize) -> bool {
    pool::set_threads(count)
}

/// How many threads one row spreads over.
#[must_use]
pub fn threads() -> usize {
    pool::threads()
}

unsafe fn answer(
    operands: &view::Operands,
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
) -> Option<u64> {
    unsafe {
        match operands.tag {
            row::GEMM => gemm::gemm(operands, words, bases),
            row::GEMM_GROUPED => grouped::gemm_grouped(operands),
            row::CONVOLVE => grouped::convolve(operands),
            row::POOL => fold::pool(operands),
            row::SCAN => fold::scan(operands),
            row::ATTEND => attend::attend(operands),
            row::SOFTMAX => rows::softmax(operands),
            row::NORMALIZE => rows::normalize(operands),
            row::GATED => rows::gated(operands),
            row::MAP_UNARY => rows::map_unary(operands),
            row::MAP_BINARY => rows::map_binary(operands),
            row::SELECT => rows::select(operands),
            row::CONVERT => data::convert(operands, words, bases),
            row::FILL => data::fill(operands),
            row::GATHER => data::gather(operands),
            row::SCATTER => data::scatter(operands),
            row::REDUCE => fold::reduce(operands),
            row::TOP_K => fold::top_k(operands),
            row::ROTATE => fold::rotate(operands),
            row::MAP_TERNARY => rows::map_ternary(operands),
            row::QUANTIZE => packing::quantize(operands),
            row::COMPACT => packing::compact(operands),
            _ => None,
        }
    }
}
