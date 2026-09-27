//! Stored-matrix contraction and its requested 8×16 NPU tile.
//!
//! # One body, named once
//!
//! Every stored matrix this container multiplies by is multiplied through
//! [`contract`]: every projection a layer performs, the head projection, and
//! every query head against every cached key. What stays outside it is the
//! pair of weighted sums a decoder takes over values it has just computed —
//! attention over the cached values, and the four active experts over their
//! outputs — which `wasm_direct_core::math::mixture::accumulate` performs as
//! one scaled addition per term over a cache laid out token by token.
//!
//! [`contract`] is the ordinary borrowed-slice loop nest. With `request-npu`,
//! whole BF16-weight regions enter [`polyasm::property::bf16_tile_8x16`], which
//! has the machine's three-pointer ABI. Finite FP32 activations are split into
//! exact BF16 terms for that tile; edge and nonrepresentable regions enter the
//! scalar loop. The marker requests placement for the tile's value-level
//! callable. It supplies no proof: the host proves the decoded function
//! record and binds its memory before placing it. `offload-proof` instead
//! marks [`contract_four`], whose scalar arguments let the compiler run its
//! `Always` check.
//!
//! # One place the request is written
//!
//! [`contracted`] is the single entry every one of those products passes
//! through. With `request-npu`, its 8×16 exact-BF16 tiles use the marked
//! [`polyasm::property::bf16_tile_8x16`] callable. With `offload-proof`, each
//! row's groups of four columns enter [`contract_four`], a scalar callable
//! checked by the compiler.
//! [`project`] hands [`contracted`] the decoded tiles of an
//! encoded weight and `crate::decoder` hands it one query head against one
//! cached key.
//!
//! # The image request
//!
//! With `request-npu`, [`contracted`] marks
//! [`polyasm::property::bf16_tile_8x16`] with an untrusted request. With
//! `offload-proof`, it marks [`contract_four`] after an `Always` proof. The
//! host independently proves a decoded record before selecting a machine in
//! either case.

use alloc::vec;

#[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
use polyasm::property::{Accelerator, arch, bf16_tile_8x16, marker};
#[cfg(feature = "offload-proof")]
use polyasm::property::{Accelerator, arch, offload};
use wasm_direct_core::math::{
    consts::{F32_ZERO, ONE, ZERO},
    quantized::Mxfp4Planes,
    weights::{Encoding, Weights},
};

use crate::config::WIDTH;

/// A row-major matrix decoder over borrowed checkpoint bytes.
///
/// BF16 tensors use `Weights`; the official expert tensors keep MXFP4 codes
/// and scales in separate planes. Both expose the same bounded scalar range
/// to the projection loop without materializing a whole expert matrix.
pub trait MatrixWeights {
    fn len(&self) -> usize;
    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()>;
}

impl<E: Encoding> MatrixWeights for Weights<'_, E> {
    fn len(&self) -> usize {
        Weights::len(self)
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        Weights::decode_range(self, start, output)
    }
}

impl MatrixWeights for Mxfp4Planes<'_> {
    fn len(&self) -> usize {
        Mxfp4Planes::len(self)
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        Mxfp4Planes::decode_range(self, start, output)
    }
}

/// One parity of the official expert's interleaved gate/up output rows.
///
/// The released `gate_up_proj` tensor stores gate row zero, up row zero,
/// gate row one, up row one, and so on. The two views borrow the same code
/// and scale planes and select even or odd rows without copying them.
#[derive(Clone, Copy, Debug)]
pub struct InterleavedMxfp4<'a> {
    both: Mxfp4Planes<'a>,
    rows: usize,
    columns: usize,
    parity: usize,
}

impl<'a> InterleavedMxfp4<'a> {
    pub fn new(
        both: Mxfp4Planes<'a>,
        rows: usize,
        columns: usize,
        parity: usize,
    ) -> Option<Self> {
        if parity > 1
            || columns == 0
            || columns % 32 != 0
            || rows.checked_mul(2)?.checked_mul(columns)? != both.len()
        {
            return None;
        }
        Some(Self {
            both,
            rows,
            columns,
            parity,
        })
    }

    pub const fn len(&self) -> usize {
        self.rows * self.columns
    }
}

impl MatrixWeights for InterleavedMxfp4<'_> {
    fn len(&self) -> usize {
        self.rows * self.columns
    }

    fn decode_range(&self, start: usize, output: &mut [f32]) -> Option<()> {
        let end = start.checked_add(output.len())?;
        if end > self.len() {
            return None;
        }
        for (offset, value) in output.iter_mut().enumerate() {
            let index = start + offset;
            let row = index / self.columns;
            let column = index % self.columns;
            let source = (row * 2 + self.parity) * self.columns + column;
            *value = self.both.get(source)?;
        }
        Some(())
    }
}

/// Decoded scalars one projection holds at a time.
///
/// The constant is a budget and not a shape. A projection takes as many whole
/// rows of the encoded weight as fit in it, so the working set stays fixed
/// however wide the matrix is and the tile the contraction receives is a
/// matrix of rows rather than one row at a time. One MXFP4 block carries
/// thirty-two values, so a multiple of thirty-two decodes whole blocks.
pub const BLOCK: usize = 32768;

/// Accumulates `sums += weights * inputs` over one row-major tile.
///
/// `weights` is `sums.len()` rows of `inputs.len()` columns, laid out row by
/// row. Each row is contracted with `inputs` in column order into that row's
/// slot, which the caller cleared or is accumulating into, so a caller that
/// walks a wide row in tiles reaches the same sum as one that passes the
/// whole row at once.
///
/// The body is the offload target: borrowed slices in, one loop nest, no
/// closure, no method call, no branch that depends on anything but the two
/// lengths. A shape that disagrees answers `None` before a single slot is
/// written. It is never inlined, because the request names this body by the
/// symbol a record carries and a folded body carries none.
#[inline(never)]
pub fn contract(
    weights: &[f32],
    inputs: &[f32],
    sums: &mut [f32],
) -> Option<()> {
    let columns = inputs.len();
    let rows = sums.len();
    if weights.len() != rows.checked_mul(columns)? {
        return None;
    }
    let mut row = ZERO;
    while row < rows {
        let base = row * columns;
        let mut column = ZERO;
        while column < columns {
            sums[row] += weights[base + column] * inputs[column];
            column += ONE;
        }
        row += ONE;
    }
    Some(())
}

/// One row-major 8×16 FP32 contraction with the three-address RNGD ABI.
///
/// The weights enter as FP32 bit patterns because a PolyASM integer indexed
/// load followed by a bitcast preserves their published BF16 values exactly.
/// Each row starts at zero and accumulates sixteen products in column order.
///
/// # Safety
///
/// `input` addresses 16 readable f32 values, `output` addresses eight writable
/// f32 values, and `weights` addresses 128 readable f32 bit patterns. The
/// three ranges are disjoint for the duration of this call.
#[inline(never)]
pub unsafe fn contract_tile_8x16(
    input: *const f32,
    output: *mut f32,
    weights: *const u32,
) {
    macro_rules! product {
        ($sum:ident, $row:literal, $column:literal) => {
            $sum +=
                f32::from_bits(unsafe { *weights.add($row * 16 + $column) })
                    * unsafe { *input.add($column) };
        };
    }
    macro_rules! row {
        ($row:literal) => {
            let mut sum = 0.0_f32;
            product!(sum, $row, 0);
            product!(sum, $row, 1);
            product!(sum, $row, 2);
            product!(sum, $row, 3);
            product!(sum, $row, 4);
            product!(sum, $row, 5);
            product!(sum, $row, 6);
            product!(sum, $row, 7);
            product!(sum, $row, 8);
            product!(sum, $row, 9);
            product!(sum, $row, 10);
            product!(sum, $row, 11);
            product!(sum, $row, 12);
            product!(sum, $row, 13);
            product!(sum, $row, 14);
            product!(sum, $row, 15);
            unsafe { *output.add($row) = sum };
        };
    }
    row!(0);
    row!(1);
    row!(2);
    row!(3);
    row!(4);
    row!(5);
    row!(6);
    row!(7);
}

/// One complete 128-row BF16 output-head window.
///
/// Input holds `WIDTH` BF16 values, output holds 128 f32 values, and weights
/// holds 128 row-major rows of `WIDTH` little-endian BF16 values. The three
/// ranges stay live and disjoint across this call.
#[inline(never)]
pub unsafe fn bf16_matvec_128x2880(
    input: *const u16,
    output: *mut f32,
    weights: *const u16,
) {
    for row in 0..128 {
        let mut sum = 0.0_f32;
        for column in 0..WIDTH {
            let offset = row * WIDTH + column;
            let bits = u16::from_le(unsafe {
                core::ptr::read_unaligned(weights.add(offset))
            });
            let weight = f32::from_bits(u32::from(bits) << 16);
            let activation = f32::from_bits(
                u32::from(u16::from_le(unsafe {
                    core::ptr::read_unaligned(input.add(column))
                })) << 16,
            );
            sum += weight * activation;
        }
        unsafe { *output.add(row) = sum };
    }
}

/// Projects one bounded output-head window through its requested callable.
pub fn project_head_window(
    bytes: &[u8],
    input: &[f32; WIDTH],
    output: &mut [f32],
) -> Option<()> {
    if bytes.len() != output.len().checked_mul(WIDTH)?.checked_mul(2)? {
        return None;
    }
    #[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
    if output.len() == 128 {
        let mut input_terms = [[0_u16; WIDTH]; 4];
        let mut passes = 1;
        let weights_supported = bytes.chunks_exact(2).all(|pair| {
            let bits = u16::from_le_bytes([pair[0], pair[1]]);
            let exponent = bits & 0x7f80;
            exponent != 0x7f80 && (exponent != 0 || bits & 0x007f == 0)
        });
        let mut device_domain = weights_supported;
        if device_domain {
            for (column, value) in input.iter().enumerate() {
                let Some((parts, count)) = bf16_components(*value) else {
                    device_domain = false;
                    break;
                };
                passes = passes.max(count);
                for (pass, part) in parts.into_iter().enumerate() {
                    input_terms[pass][column] = (part.to_bits() >> 16) as u16;
                }
            }
        }
        if device_domain {
            output.fill(0.0);
            let kernel =
                marker::<Accelerator, arch::Npu, _>(bf16_matvec_128x2880);
            let mut partial = [0.0_f32; 128];
            for term in input_terms.iter().take(passes) {
                // SAFETY: the fixed-size terms and output remain live and
                // disjoint from the checked BF16 weight byte window.
                unsafe {
                    kernel(
                        term.as_ptr(),
                        partial.as_mut_ptr(),
                        bytes.as_ptr().cast(),
                    );
                }
                for (sum, value) in output.iter_mut().zip(partial) {
                    *sum += value;
                }
            }
            return Some(());
        }
    }
    let weights =
        Weights::new(bytes, wasm_direct_core::math::weights::BFloat16)?;
    project(&weights, input, None, output)
}

/// One bounded row-major BF16 matrix-vector product.
///
/// R0 addresses `columns` BF16 values, R1 addresses `rows` FP32 outputs,
/// and R2 addresses `rows * columns` BF16 weights. The ranges are disjoint
/// and live for the call. Rows are in 1..=128 and columns in 1..=4096.
#[inline(never)]
pub unsafe fn bf16_matvec_window(
    input: *const u16,
    output: *mut f32,
    weights: *const u16,
    rows: u32,
    columns: u32,
) {
    if rows == 0 || rows > 128 || columns == 0 || columns > 4096 {
        return;
    }
    for row in 0..rows as usize {
        let mut sum = 0.0_f32;
        for column in 0..columns as usize {
            let offset = row * columns as usize + column;
            let weight = u16::from_le(unsafe {
                core::ptr::read_unaligned(weights.add(offset))
            });
            let activation = u16::from_le(unsafe {
                core::ptr::read_unaligned(input.add(column))
            });
            sum += f32::from_bits(u32::from(weight) << 16)
                * f32::from_bits(u32::from(activation) << 16);
        }
        unsafe { *output.add(row) = sum };
    }
}

#[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
fn windowed_contract(
    weights: &[f32],
    inputs: &[f32],
    sums: &mut [f32],
) -> Option<()> {
    let rows = sums.len();
    let columns = inputs.len();
    if !(8..=128).contains(&rows)
        || !(16..=4096).contains(&columns)
        || weights.len() != rows.checked_mul(columns)?
    {
        return None;
    }
    let mut encoded = vec![0_u16; weights.len()];
    for (destination, weight) in encoded.iter_mut().zip(weights) {
        if !exact_bf16(*weight) {
            return None;
        }
        *destination = (weight.to_bits() >> 16) as u16;
    }
    let mut terms = core::array::from_fn::<_, 4, _>(|_| vec![0_u16; columns]);
    let mut passes = 1;
    for (column, value) in inputs.iter().enumerate() {
        let (parts, count) = bf16_components(*value)?;
        passes = passes.max(count);
        for (pass, part) in parts.into_iter().enumerate() {
            terms[pass][column] = (part.to_bits() >> 16) as u16;
        }
    }
    let kernel = marker::<Accelerator, arch::Npu, _>(bf16_matvec_window);
    let mut partial = vec![0.0_f32; rows];
    for term in terms.iter().take(passes) {
        // SAFETY: the three independent buffers cover the exact fixed
        // extents, and every BF16 source value has entered the device domain.
        unsafe {
            kernel(
                term.as_ptr(),
                partial.as_mut_ptr(),
                encoded.as_ptr(),
                rows as u32,
                columns as u32,
            );
        }
        for (sum, value) in sums.iter_mut().zip(&partial) {
            *sum += *value;
        }
    }
    Some(())
}

/// Whether one scalar is a finite normal BF16 value or zero.
#[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
#[inline]
fn exact_bf16(value: f32) -> bool {
    let bits = value.to_bits();
    let exponent = bits & 0x7f80_0000;
    value == 0.0
        || (exponent != 0 && exponent != 0x7f80_0000 && bits & 0xffff == 0)
}

/// A finite FP32 value as at most four exact normal-BF16 components.
///
/// Clearing the low sixteen fraction bits gives one device operand. The
/// remaining FP32 difference is split the same way until it is zero. Each
/// component is verified before it enters the NPU tile; tiny residuals that
/// the hardware BF16 domain cannot hold return `None` and take the scalar
/// path. The four slots cover an FP32 significand, with the fourth reserved
/// for a carry after subtraction.
#[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
fn bf16_components(value: f32) -> Option<([f32; 4], usize)> {
    if !value.is_finite() {
        return None;
    }
    let mut parts = [0.0_f32; 4];
    let mut residual = value;
    for index in 0..parts.len() {
        if residual == 0.0 {
            return Some((parts, index.max(1)));
        }
        let next = f32::from_bits(residual.to_bits() & 0xffff_0000);
        if !exact_bf16(next) || next == 0.0 {
            return None;
        }
        parts[index] = next;
        residual -= next;
    }
    (residual == 0.0).then_some((parts, 4))
}

/// Contracts whole 8×16 tiles through the requested callable and computes
/// every edge with the scalar kernel. BF16 checkpoint weights enter directly;
/// FP32 activations enter as a sum of exact BF16 operands. Splitting changes
/// the association of rounded additions while preserving each FP32 input's
/// real-number value. Values outside the verified BF16 domain take the scalar
/// path before a device task is considered.
#[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
fn tiled_contract(
    weights: &[f32],
    inputs: &[f32],
    sums: &mut [f32],
) -> Option<()> {
    let columns = inputs.len();
    let rows = sums.len();
    if weights.len() != rows.checked_mul(columns)? {
        return None;
    }
    let kernel = marker::<Accelerator, arch::Npu, _>(bf16_tile_8x16);
    let mut row = 0;
    while rows - row >= 8 {
        let mut column = 0;
        while columns - column >= 16 {
            let mut tile_weights = [0.0_f32; 128];
            for tile_row in 0..8 {
                let start = (row + tile_row) * columns + column;
                tile_weights[tile_row * 16..(tile_row + 1) * 16]
                    .copy_from_slice(&weights[start..start + 16]);
            }
            let tile_input = &inputs[column..column + 16];
            let mut input_terms = [[0.0_f32; 16]; 4];
            let mut passes = 1;
            let mut device_domain =
                tile_weights.iter().all(|value| exact_bf16(*value));
            if device_domain {
                for (tile_column, value) in tile_input.iter().enumerate() {
                    let Some((parts, count)) = bf16_components(*value) else {
                        device_domain = false;
                        break;
                    };
                    passes = passes.max(count);
                    for (pass, part) in parts.into_iter().enumerate() {
                        input_terms[pass][tile_column] = part;
                    }
                }
            }
            if device_domain {
                let mut tile_output = [0.0_f32; 8];
                for part in input_terms.iter().take(passes) {
                    // SAFETY: all three slices have the exact tile size,
                    // remain live across the call, and occupy independent
                    // storage. Every operand was checked as exact BF16.
                    unsafe {
                        kernel(
                            part.as_ptr(),
                            tile_output.as_mut_ptr(),
                            tile_weights.as_ptr().cast(),
                        );
                    }
                    for tile_row in 0..8 {
                        sums[row + tile_row] += tile_output[tile_row];
                    }
                }
            } else {
                for tile_row in 0..8 {
                    let start = (row + tile_row) * columns + column;
                    for tile_column in 0..16 {
                        sums[row + tile_row] += weights[start + tile_column]
                            * tile_input[tile_column];
                    }
                }
            }
            column += 16;
        }
        for tile_row in 0..8 {
            let start = (row + tile_row) * columns;
            for tail in column..columns {
                sums[row + tile_row] += weights[start + tail] * inputs[tail];
            }
        }
        row += 8;
    }
    if row < rows {
        contract(&weights[row * columns..], inputs, &mut sums[row..])?;
    }
    Some(())
}

/// Four consecutive multiply-accumulates using only scalar value arguments.
///
/// The compiler can retain this function's identity in a PolyASM record and
/// emit the NPU request. The host's separate proof still decides placement;
/// the function's request supplies no evidence about device support.
#[cfg(any(feature = "offload-proof", test))]
#[inline(never)]
pub fn contract_four(
    sum: f32,
    w0: f32,
    x0: f32,
    w1: f32,
    x1: f32,
    w2: f32,
    x2: f32,
    w3: f32,
    x3: f32,
) -> f32 {
    sum + w0 * x0 + w1 * x1 + w2 * x2 + w3 * x3
}

/// The contraction through the compiler's optional function request.
///
/// This is the one entry every product of a stored matrix passes through.
/// With `request-npu`, the marker takes the exact 8×16 matrix tile
/// [`polyasm::property::bf16_tile_8x16`] and answers the same callable. With
/// `offload-proof`, the marker checks [`contract_four`] and answers it to the
/// four-column row loop.
///
/// The request marker names the actual body without claiming proof.
/// Placement reads the image record and checks it independently.
pub fn contracted(
    weights: &[f32],
    inputs: &[f32],
    sums: &mut [f32],
) -> Option<()> {
    #[cfg(feature = "offload-proof")]
    {
        let kernel = offload::<Accelerator, arch::Npu, _>(contract_four);
        return four_column_contract(weights, inputs, sums, kernel);
    }

    #[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
    {
        if windowed_contract(weights, inputs, sums).is_some() {
            return Some(());
        }
        return tiled_contract(weights, inputs, sums);
    }

    #[cfg(not(any(feature = "offload-proof", feature = "request-npu")))]
    {
        contract(weights, inputs, sums)
    }
}

#[cfg(any(feature = "offload-proof", test))]
fn four_column_contract(
    weights: &[f32],
    inputs: &[f32],
    sums: &mut [f32],
    kernel: impl Fn(f32, f32, f32, f32, f32, f32, f32, f32, f32) -> f32,
) -> Option<()> {
    let columns = inputs.len();
    if weights.len() != sums.len().checked_mul(columns)? {
        return None;
    }
    for (row, sum) in sums.iter_mut().enumerate() {
        let base = row * columns;
        let mut column = ZERO;
        while columns - column >= 4 {
            *sum = kernel(
                *sum,
                weights[base + column],
                inputs[column],
                weights[base + column + 1],
                inputs[column + 1],
                weights[base + column + 2],
                inputs[column + 2],
                weights[base + column + 3],
                inputs[column + 3],
            );
            column += 4;
        }
        while column < columns {
            *sum += weights[base + column] * inputs[column];
            column += ONE;
        }
    }
    Some(())
}

/// Computes `output = weight * input + bias` from borrowed encoded weights,
/// with every contraction taken through [`contracted`].
///
/// The encoded checkpoint is decoded into tiles of whole rows, as many rows
/// as [`BLOCK`] scalars hold, so the working set stays fixed however wide the
/// matrix is and the contraction receives a row-major matrix rather than a
/// single row. A row wider than the budget is contracted in column tiles
/// instead, one row at a time. Either way accumulation runs along one row in
/// column order into that row's output slot, so the sum a row reaches is the
/// sum of the whole row taken in order.
///
/// `None` bias means no bias. Every shape is checked before a write: a weight
/// count that disagrees with the input and output lengths, or a bias that
/// disagrees with the output length, answers `None` with the output
/// untouched. A decoding failure inside the walk may leave earlier rows
/// written, which is what a borrowed checkpoint that stops halfway means.
pub fn project<W: MatrixWeights + ?Sized>(
    weight: &W,
    input: &[f32],
    bias: Option<&[f32]>,
    output: &mut [f32],
) -> Option<()> {
    let columns = input.len();
    let rows = output.len();
    if weight.len() != columns.checked_mul(rows)?
        || bias.is_some_and(|bias| bias.len() != rows)
    {
        return None;
    }
    for slot in output.iter_mut() {
        *slot = F32_ZERO;
    }
    #[cfg(all(feature = "request-npu", not(feature = "offload-proof")))]
    let budget = 128 * 4096;
    #[cfg(not(all(feature = "request-npu", not(feature = "offload-proof"))))]
    let budget = BLOCK;
    let held = if columns == ZERO {
        rows
    } else {
        (budget / columns).min(128).min(rows)
    };
    let span = if held == ZERO { budget } else { held * columns };
    let mut decoded = vec![F32_ZERO; span];
    let mut row = ZERO;
    while row < rows {
        if held == ZERO {
            let mut column = ZERO;
            while column < columns {
                let count = budget.min(columns - column);
                weight.decode_range(
                    row * columns + column,
                    &mut decoded[..count],
                )?;
                contracted(
                    &decoded[..count],
                    &input[column..column + count],
                    &mut output[row..row + ONE],
                )?;
                column += count;
            }
            row += ONE;
        } else {
            let taken = held.min(rows - row);
            let tile = taken * columns;
            weight.decode_range(row * columns, &mut decoded[..tile])?;
            contracted(&decoded[..tile], input, &mut output[row..row + taken])?;
            row += taken;
        }
    }
    if let Some(bias) = bias {
        for (slot, value) in output.iter_mut().zip(bias) {
            *slot += *value;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_and_up_select_alternating_published_mxfp4_rows() {
        let mut blocks = [0_u8; 64];
        for (row, code) in [0x11, 0x22, 0x33, 0x44].into_iter().enumerate() {
            blocks[row * 16..(row + 1) * 16].fill(code);
        }
        let scales = [127_u8; 4];
        let both = Mxfp4Planes::new(&blocks, &scales).unwrap();
        let gate = InterleavedMxfp4::new(both, 2, 32, 0).unwrap();
        let up = InterleavedMxfp4::new(both, 2, 32, 1).unwrap();
        let mut gate_values = [0.0_f32; 64];
        let mut up_values = [0.0_f32; 64];
        gate.decode_range(0, &mut gate_values).unwrap();
        up.decode_range(0, &mut up_values).unwrap();
        assert_eq!(gate_values[0], 0.5);
        assert_eq!(gate_values[32], 1.5);
        assert_eq!(up_values[0], 1.0);
        assert_eq!(up_values[32], 2.0);
    }

    #[test]
    fn four_column_path_preserves_row_order_and_scalar_tail() {
        let weights = [
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0,
            13.0, 14.0, 15.0,
        ];
        let inputs = [0.25, 0.5, 1.0, 2.0, 4.0];
        let mut expected = [1.0, 2.0, -3.0];
        let mut actual = expected;
        assert_eq!(contract(&weights, &inputs, &mut expected), Some(()));
        assert_eq!(
            four_column_contract(&weights, &inputs, &mut actual, contract_four),
            Some(())
        );
        assert_eq!(actual, expected);

        let mut untouched = actual;
        assert_eq!(
            four_column_contract(
                &weights[..14],
                &inputs,
                &mut untouched,
                contract_four
            ),
            None
        );
        assert_eq!(untouched, actual);
    }
}
