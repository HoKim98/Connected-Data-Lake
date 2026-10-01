//! Dense decoder stages over row-major tensors and explicit workspace storage.
//!
//! Each descriptor word stores a tensor address, an integer dimension, or the
//! low 32 bits of an f32 scalar. Tensor addresses use the executing target's
//! address space. BF16 tensors use u16 elements; indices use i32 elements.
//! Workspaces hold one token and are reused across the token dimension.

use wasm_direct_core::math::{decoder::Math,
    elementary::{Portable, exp_values, max_values, sum_values}};

unsafe fn word(words: *const u64, index: usize) -> u64 {
    unsafe { *words.add(index) }
}

unsafe fn address<T>(words: *const u64, index: usize) -> *mut T {
    unsafe { word(words, index) as usize as *mut T }
}

unsafe fn bf16_read(values: *const u16, index: usize) -> f32 {
    unsafe { f32::from_bits((*values.add(index) as u32) << 16) }
}

fn bf16_bits(value: f32) -> u16 {
    let bits = value.to_bits();
    (bits.wrapping_add(0x7fff + ((bits >> 16) & 1)) >> 16) as u16
}

fn bf16_round(value: f32) -> f32 {
    f32::from_bits((bf16_bits(value) as u32) << 16)
}

unsafe fn bf16_write(values: *mut u16, index: usize, value: f32) {
    unsafe { *values.add(index) = bf16_bits(value); }
}

/// Adds BF16 arrays with FP32 arithmetic and round-to-nearest-even output.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal either input.
#[inline(never)]
pub unsafe fn add_bf16(lhs: *const u16, rhs: *const u16, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(lhs, element) + bf16_read(rhs, element));
        }
    }
}

/// Adds FP32 values to BF16 values and rounds the final sum to BF16.
///
/// # Safety
/// All pointers cover `length` elements. Output may equal the BF16 input and
/// occupies storage disjoint from the FP32 input.
#[inline(never)]
pub unsafe fn add_f32_bf16_to_bf16(lhs: *const f32, rhs: *const u16,
    output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *lhs.add(element) + bf16_read(rhs, element));
        }
    }
}

/// Multiplies BF16 arrays with FP32 arithmetic and round-to-nearest-even output.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal either input.
#[inline(never)]
pub unsafe fn mul_bf16(lhs: *const u16, rhs: *const u16, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(lhs, element) * bf16_read(rhs, element));
        }
    }
}

/// Multiplies FP32 values by BF16 values and rounds the final product to BF16.
///
/// # Safety
/// All pointers cover `length` elements. Output may equal the BF16 input and
/// occupies storage disjoint from the FP32 input.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mul_f32_bf16_to_bf16(lhs: *const f32, rhs: *const u16,
    output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *lhs.add(element) * bf16_read(rhs, element));
        }
    }
}

/// Multiplies FP32 arrays and stores round-to-nearest-even BF16 results.
///
/// # Safety
/// Inputs cover `length` FP32 elements. Output covers `length` BF16 elements
/// and occupies storage disjoint from both input arrays.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn mul_f32_to_bf16(lhs: *const f32, rhs: *const f32,
    output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *lhs.add(element) * *rhs.add(element));
        }
    }
}

/// Applies the stable SiLU expression and rounds each result to BF16.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn silu_bf16(input: *const u16, output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            let gate = bf16_read(input, element);
            let exponential = Portable.exp(-gate.abs());
            let value = if gate >= 0.0 {
                gate / (1.0 + exponential)
            } else {
                gate * exponential / (1.0 + exponential)
            };
            bf16_write(output, element, value);
        }
    }
}

/// Applies FP32 sigmoid followed by multiplication and stores BF16 results.
///
/// # Safety
/// Input covers `length` FP32 elements and output covers `length` BF16
/// elements. Output may share input's base address for forward compression.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn silu_f32_to_bf16(input: *const f32, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            let gate = *input.add(element);
            let sigmoid = 1.0 / (1.0 + Portable.exp(-gate));
            bf16_write(output, element, sigmoid * gate);
        }
    }
}

/// Applies the stable FP32 SiLU expression and stores FP32 results.
///
/// # Safety
/// Each pointer covers `length` FP32 elements. Output may equal input.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn silu_f32(input: *const f32, output: *mut f32, length: usize) {
    unsafe {
        for element in 0..length {
            let gate = *input.add(element);
            let sigmoid = 1.0 / (1.0 + Portable.exp(-gate));
            *output.add(element) = sigmoid * gate;
        }
    }
}

/// Multiplies BF16 elements by an FP32 scalar and rounds each output to BF16.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn scale_bf16(input: *const u16, output: *mut u16, scale: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, bf16_read(input, element) * scale);
        }
    }
}

/// Multiplies each FP32 element by a scalar.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn scale_f32(input: *const f32, output: *mut f32, scale: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            *output.add(element) = *input.add(element) * scale;
        }
    }
}

/// Subtracts one scalar from each FP32 element.
///
/// # Safety
/// Each pointer covers `length` elements. Output may equal input.
#[inline(never)]
pub unsafe fn subtract_f32(input: *const f32, output: *mut f32, scalar: f32,
    length: usize) {
    unsafe {
        for element in 0..length {
            *output.add(element) = *input.add(element) - scalar;
        }
    }
}

/// Divides FP32 elements by a scalar and rounds each result to BF16.
///
/// # Safety
/// The pointers cover `length` elements in their respective element types.
#[inline(never)]
pub unsafe fn divide_f32_to_bf16(input: *const f32, output: *mut u16,
    denominator: f32, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *input.add(element) / denominator);
        }
    }
}

/// Returns the reciprocal square root after division and an additive offset.
#[inline(never)]
pub fn reciprocal_sqrt(value: f32, divisor: f32, offset: f32) -> f32 {
    1.0 / wasm_direct_core::math::elementary::sqrt(value / divisor + offset)
}

/// Adds squared BF16 values in FP32 source order.
///
/// # Safety
/// Input covers `length` BF16 elements.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn square_sum(input: *const u16, length: usize) -> f32 {
    unsafe {
        let mut sum = 0.0_f32;
        for index in 0..length {
            let value = bf16_read(input, index);
            sum += value * value;
        }
        sum
    }
}

/// Divides one FP32 value before adding its FP32 offset.
#[inline(never)]
pub fn mean_offset(value: f32, divisor: f32, offset: f32) -> f32 {
    value / divisor + offset
}

/// Adds an FP32 offset after the ordered square sum and division.
///
/// # Safety
/// Input covers `length` BF16 elements.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn partial_square_mean(input: *const u16, length: usize,
    divisor: f32, offset: f32) -> f32 {
    unsafe {
        mean_offset(square_sum(input, length), divisor, offset)
    }
}

/// Returns the reciprocal root-mean-square with an FP32 additive offset.
///
/// # Safety
/// Input covers `width` BF16 elements and `width` is positive.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn rms_inverse(input: *const u16, width: usize, epsilon: f32) -> f32 {
    unsafe {
        let mut sum = 0.0_f32;
        project_f32(input, input, core::ptr::null(), &mut sum, 1, width);
        reciprocal_sqrt(sum, width as f32, epsilon)
    }
}

/// RMS-normalize one BF16 row as Qwen2's RMSNorm does: the scaled row rounds
/// to BF16 before the BF16 gamma product.
unsafe fn normalize(input: *const u16, weight: *const u16, output: *mut u16,
    width: usize, epsilon: f32) {
    unsafe { rms_norm_rows(input, weight, output, 1, width, epsilon); }
}

/// RMS-normalize `rows` contiguous BF16 rows of `width` elements as Qwen2's
/// RMSNorm does: each row scales by its reciprocal RMS, rounds to BF16, and
/// multiplies the BF16 gamma row with BF16 rounding.
///
/// # Safety
/// Input and output cover `rows * width` elements; gamma covers `width`.
/// Output equals input or occupies disjoint storage.
#[inline(never)]
pub unsafe fn rms_norm_rows(input: *const u16, gamma: *const u16, output: *mut u16,
    rows: usize, width: usize, epsilon: f32) {
    unsafe {
        for row in 0..rows {
            let source = input.add(row * width);
            let target = output.add(row * width);
            let inverse = rms_inverse(source, width, epsilon);
            scale_bf16(source, target, inverse, width);
            mul_bf16(target, gamma, target, width);
        }
    }
}

/// Words of the row-wise stages' three 50 KiB staging windows.
const TOKENWISE_WINDOWS: usize = 3 * 51200 / 8 + 32;
/// Words of the attention stages' two 32.5 KiB staging windows.
const ATTENTION_WINDOWS: usize = 2 * 33280 / 8 + 32;

/// A stage's 256-byte aligned staging windows, shared by its row-wise
/// helpers. Every helper writes a window before reading it.
struct Windows { base: usize, bytes: usize }

impl Windows {
    fn over<const WORDS: usize>(storage: &mut core::mem::MaybeUninit<[u64; WORDS]>,
        count: usize) -> Self {
        Self { base: (storage.as_mut_ptr() as usize + 255) & !255,
            bytes: ((WORDS - 32) * 8 / count) & !255 }
    }

    fn get<T>(&self, index: usize) -> *mut T {
        (self.base + index * self.bytes) as *mut T
    }
}

/// The `count` indices at `source` read from local window `index` when they
/// fit it: one copy moves them, and the returned pointer names the copy.
unsafe fn staged_indices(windows: &Windows, index: usize, source: *const i32, count: usize)
    -> *const i32 {
    unsafe {
        if count == 0 || count * 4 > windows.bytes { return source; }
        let target = windows.get::<i32>(index);
        core::ptr::copy_nonoverlapping(source, target, count);
        target
    }
}

/// Fill `copies` consecutive rows at `destination` with the `width`-element
/// row at `source`; each copy doubles the filled span.
unsafe fn repeat_row(source: *const u16, destination: *mut u16, width: usize, copies: usize) {
    unsafe {
        if copies == 0 { return; }
        core::ptr::copy_nonoverlapping(source, destination, width);
        let mut filled = 1;
        while filled < copies {
            let count = core::cmp::min(filled, copies - filled);
            core::ptr::copy_nonoverlapping(destination, destination.add(filled * width),
                count * width);
            filled += count;
        }
    }
}

/// RMS-normalize `rows` contiguous BF16 rows of `width` elements into rows
/// `output_stride` elements apart. Row groups that fit a local window pass
/// through one local copy of the group and its results.
unsafe fn normalize_rows(windows: &mut Windows, input: *const u16, weight: *const u16,
    output: *mut u16, rows: usize, width: usize, output_stride: usize, epsilon: f32) {
    unsafe {
        if width * 2 > windows.bytes {
            for row in 0..rows {
                normalize(input.add(row * width), weight, output.add(row * output_stride),
                    width, epsilon);
            }
            return;
        }
        let staged_input = windows.get::<u16>(1);
        let staged_output = windows.get::<u16>(2);
        let group = core::cmp::min(windows.bytes / (width * 2), rows);
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            core::ptr::copy_nonoverlapping(input.add(row * width), staged_input, count * width);
            rms_norm_rows(staged_input, weight, staged_output, count, width, epsilon);
            store_rows(staged_output, output.add(row * output_stride), count, width, output_stride);
            row += count;
        }
    }
}

/// Copy `count` contiguous rows of `width` elements to rows `stride` apart.
unsafe fn store_rows(source: *const u16, target: *mut u16, count: usize, width: usize,
    stride: usize) {
    unsafe {
        if stride == width {
            core::ptr::copy_nonoverlapping(source, target, count * width);
            return;
        }
        for index in 0..count {
            core::ptr::copy_nonoverlapping(source.add(index * width), target.add(index * stride),
                width);
        }
    }
}

/// `sum = bf16(projected + residual)` into `sums`, then the RMSNorm of `sum`
/// into `normalized`, over `rows` rows of `width` elements. Rows that fit one
/// local window pass through local copies; more rows take one sum over every
/// element and normalize through local copies of row groups.
unsafe fn residual_norm_rows(windows: &mut Windows, projected: *const f32,
    residual: *const u16, weight: *const u16, sums: *mut u16, normalized: *mut u16,
    rows: usize, width: usize, epsilon: f32) {
    unsafe {
        if rows * width * 4 <= windows.bytes {
            residual_norm_staged(windows, projected, residual, weight, sums, normalized,
                rows, width, epsilon);
            return;
        }
        add_f32_bf16_to_bf16(projected, residual, sums, rows * width);
        normalize_rows(windows, sums, weight, normalized, rows, width, width, epsilon);
    }
}

/// `output[r, c] = bf16(projected[r, c] + bias[c])`; a null bias adds zero.
/// Rows that fit one local window pass through local copies; for more rows
/// the output rows first hold copies of the bias row, and one sum over every
/// element reads each bias element before it writes the result there.
unsafe fn add_bias_rows(windows: &mut Windows, projected: *const f32, bias: *const u16,
    output: *mut u16, rows: usize, width: usize) {
    unsafe {
        if rows * width * 4 <= windows.bytes {
            add_bias_staged(windows, projected, bias, output, rows, width);
            return;
        }
        if bias.is_null() {
            core::ptr::write_bytes(output, 0, width);
            repeat_row(output, output.add(width), width, rows - 1);
        } else {
            repeat_row(bias, output, width, rows);
        }
        add_f32_bf16_to_bf16(projected, output, output, rows * width);
    }
}

/// `sum = bf16(projected + residual)` into `sums`, then the RMSNorm of `sum`
/// into `normalized`, over `rows` rows of `width` elements. Row groups pass
/// through local copies of the FP32 and BF16 operands.
unsafe fn residual_norm_staged(windows: &mut Windows, projected: *const f32,
    residual: *const u16, weight: *const u16, sums: *mut u16, normalized: *mut u16,
    rows: usize, width: usize, epsilon: f32) {
    unsafe {
        if width * 4 > windows.bytes {
            add_f32_bf16_to_bf16(projected, residual, sums, rows * width);
            for row in 0..rows {
                normalize(sums.add(row * width), weight, normalized.add(row * width),
                    width, epsilon);
            }
            return;
        }
        let staged_projected = windows.get::<f32>(0);
        let staged_sum = windows.get::<u16>(1);
        let staged_normalized = windows.get::<u16>(2);
        let group = core::cmp::min(windows.bytes / (width * 4), rows);
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            core::ptr::copy_nonoverlapping(projected.add(row * width), staged_projected,
                count * width);
            core::ptr::copy_nonoverlapping(residual.add(row * width), staged_sum, count * width);
            add_f32_bf16_to_bf16(staged_projected, staged_sum, staged_sum, count * width);
            core::ptr::copy_nonoverlapping(staged_sum, sums.add(row * width), count * width);
            rms_norm_rows(staged_sum, weight, staged_normalized, count, width, epsilon);
            core::ptr::copy_nonoverlapping(staged_normalized, normalized.add(row * width),
                count * width);
            row += count;
        }
    }
}

/// `output[r, c] = bf16(projected[r, c] + bias[c])`; a null bias adds zero.
/// Row groups that fit a local window pass through local copies, and each
/// staged row adds the staged bias row, which holds zeros for a null bias.
unsafe fn add_bias_staged(windows: &mut Windows, projected: *const f32, bias: *const u16,
    output: *mut u16, rows: usize, width: usize) {
    unsafe {
        if width * 4 > windows.bytes {
            for row in 0..rows {
                for channel in 0..width {
                    let offset = if bias.is_null() { 0.0 } else { bf16_read(bias, channel) };
                    bf16_write(output, row * width + channel,
                        *projected.add(row * width + channel) + offset);
                }
            }
            return;
        }
        let staged_bias = windows.get::<u16>(0);
        let staged_input = windows.get::<f32>(1);
        let staged_output = windows.get::<u16>(2);
        let group = core::cmp::min(windows.bytes / (width * 4), rows);
        if bias.is_null() {
            core::ptr::write_bytes(staged_bias, 0, group * width);
        } else {
            repeat_row(bias, staged_bias, width, group);
        }
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            core::ptr::copy_nonoverlapping(projected.add(row * width), staged_input, count * width);
            add_f32_bf16_to_bf16(staged_input, staged_bias, staged_output, count * width);
            core::ptr::copy_nonoverlapping(staged_output, output.add(row * width), count * width);
            row += count;
        }
    }
}

/// Rotate `rows` rows of `heads` heads by each row's position. Row groups
/// that fit a local window pass through local copies of rows and
/// coefficients; a group of consecutive positions copies its coefficient
/// rows at once.
unsafe fn rotate_rows(windows: &mut Windows, values: *mut u16, table: *const u16,
    positions: *const i32, rows: usize, heads: usize, head_width: usize) {
    unsafe {
        let width = heads * head_width;
        let half = head_width / 2;
        let positions = staged_indices(windows, 2, positions, rows);
        if width * 2 > windows.bytes || half * 2 != head_width || half * 8 > windows.bytes {
            for row in 0..rows {
                rotate(values.add(row * width), table, *positions.add(row) as usize,
                    heads, head_width);
            }
            return;
        }
        let staged = windows.get::<u16>(0);
        let coefficients = windows.get::<u16>(1);
        let group = core::cmp::min(windows.bytes / (width * 2), windows.bytes / (half * 8));
        let mut row = 0;
        while row < rows {
            let limit = core::cmp::min(group, rows - row);
            let first = *positions.add(row);
            let mut count = 1;
            while count < limit && *positions.add(row + count) == first + count as i32 {
                count += 1;
            }
            core::ptr::copy_nonoverlapping(values.add(row * width), staged, count * width);
            core::ptr::copy_nonoverlapping(table.add(first as usize * half * 4), coefficients,
                count * half * 4);
            for index in 0..count {
                let staged_row = staged.add(index * width);
                transform_pairs(staged_row, coefficients.add(index * half * 4), staged_row,
                    half, heads);
            }
            core::ptr::copy_nonoverlapping(staged, values.add(row * width), count * width);
            row += count;
        }
    }
}

/// Row-major BF16 matrix-vector product with an optional BF16 bias vector.
///
/// # Safety
/// Tensor addresses cover rows × columns, columns, rows, and rows elements
/// for weight, input, optional bias, and output, respectively.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn project(input: *const u16, weight: *const u16, bias: *const u16,
    output: *mut u16, rows: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            let mut sum = 0.0_f32;
            for column in 0..columns {
                sum += bf16_read(weight, row * columns + column) * bf16_read(input, column);
            }
            let offset = if bias.is_null() { 0.0 } else { bf16_read(bias, row) };
            bf16_write(output, row, sum + offset);
        }
    }
}

/// Contracts BF16 matrices [rows, columns] and [outputs, columns].
///
/// # Safety
/// Input and weight cover their matrix extents. Output covers [rows, outputs]
/// and occupies storage disjoint from both input matrices.
#[inline(never)]
pub unsafe fn matmul_bf16(input: *const u16, weights: *const u16,
    output: *mut u16, rows: usize, outputs: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(input, row * columns + column)
                        * bf16_read(weights, channel * columns + column);
                }
                bf16_write(output, row * outputs + channel, sum);
            }
        }
    }
}

/// Multiply BF16 matrices [rows, columns] and [outputs, columns] into FP32.
///
/// # Safety
/// Input and weights cover their shapes; output covers [rows, outputs] and
/// occupies storage disjoint from both input matrices.
#[inline(never)]
pub unsafe fn matmul_f32(input: *const u16, weights: *const u16, output: *mut f32,
    rows: usize, outputs: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(weights, channel * columns + column)
                        * bf16_read(input, row * columns + column);
                }
                *output.add(row * outputs + channel) = sum;
            }
        }
    }
}

/// Contracts the leading columns of BF16 rows with independent storage strides.
///
/// # Safety
/// Input and weight row strides cover `columns` elements. Output covers
/// [rows, outputs] FP32 elements and occupies its own storage.
#[inline(never)]
pub unsafe fn matmul_strided_f32(input: *const u16, weights: *const u16,
    output: *mut f32, rows: usize, outputs: usize, columns: usize,
    input_stride: usize, weight_stride: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(weights, channel * weight_stride + column)
                        * bf16_read(input, row * input_stride + column);
                }
                *output.add(row * outputs + channel) = sum;
            }
        }
    }
}

unsafe fn project_batch(input: *const u16, weights: *const u16, bias: *const u16,
    output: *mut u16, projection: *mut f32, rows: usize, outputs: usize,
    columns: usize, input_stride: usize, weight_stride: usize) {
    unsafe {
        matmul_strided_f32(input, weights, projection, rows, outputs, columns,
            input_stride, weight_stride);
        for row in 0..rows {
            for channel in 0..outputs {
                let offset = if bias.is_null() {
                    if weight_stride > columns {
                        bf16_read(weights, channel * weight_stride + columns)
                    } else { 0.0 }
                } else { bf16_read(bias, channel) };
                bf16_write(output, row * outputs + channel,
                    *projection.add(row * outputs + channel) + offset);
            }
        }
    }
}

/// Row-major BF16 matrix-vector product with an FP32 output vector.
///
/// # Safety
/// Tensor addresses cover rows × columns, columns, rows, and rows elements
/// for weight, input, optional BF16 bias, and FP32 output, respectively.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn project_f32(input: *const u16, weight: *const u16, bias: *const u16,
    output: *mut f32, rows: usize, columns: usize) {
    unsafe {
        for row in 0..rows {
            let mut sum = 0.0_f32;
            for column in 0..columns {
                sum += bf16_read(weight, row * columns + column) * bf16_read(input, column);
            }
            let offset = if bias.is_null() { 0.0 } else { bf16_read(bias, row) };
            *output.add(row) = sum + offset;
        }
    }
}

/// Applies one 2×2 BF16 coefficient matrix to each split pair in every group.
///
/// # Safety
/// Input and output cover [groups, 2, pairs]; coefficients cover [pairs, 2, 2].
/// Output equals input or occupies disjoint storage. Coefficients occupy
/// storage disjoint from output.
#[inline(never)]
pub unsafe fn transform_pairs(input: *const u16, coefficients: *const u16,
    output: *mut u16, pairs: usize, groups: usize) {
    unsafe {
        for group in 0..groups {
            for pair in 0..pairs {
                let left_index = group * 2 * pairs + pair;
                let right_index = left_index + pairs;
                let left = bf16_read(input, left_index);
                let right = bf16_read(input, right_index);
                let a = bf16_read(coefficients, pair * 4);
                let b = bf16_read(coefficients, pair * 4 + 1);
                let c = bf16_read(coefficients, pair * 4 + 2);
                let d = bf16_read(coefficients, pair * 4 + 3);
                bf16_write(output, left_index, left * a + right * b);
                bf16_write(output, right_index, left * c + right * d);
            }
        }
    }
}

unsafe fn rotate(values: *mut u16, table: *const u16, position: usize,
    heads: usize, head_width: usize) {
    unsafe {
        let half = head_width / 2;
        let coefficients = table.add(position * half * 4);
        if half * 2 == head_width {
            transform_pairs(values, coefficients, values, half, heads);
        } else {
            for head in 0..heads {
                let row = values.add(head * head_width);
                transform_pairs(row, coefficients, row, half, 1);
            }
        }
    }
}

unsafe fn pre_attention(hidden: *const u16, norm_weight: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16, k_bias: *const u16,
    v_weight: *const u16, v_bias: *const u16, rope: *const u16,
    positions: *const i32, scatter: *const i32, k_cache: *mut u16, v_cache: *mut u16,
    query: *mut u16, normalized: *mut u16, key: *mut u16, value: *mut u16,
    projection: *mut f32,
    hidden_width: usize, query_heads: usize, kv_heads: usize, head_width: usize,
    epsilon: f32, cache_block_size: usize, projection_columns: usize, tokens: usize) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        for token in 0..tokens {
            let row = normalized.add(token * projection_columns);
            if *scatter.add(token) >= 0 {
                normalize(hidden.add(token * hidden_width), norm_weight, row,
                    hidden_width, epsilon);
                for column in hidden_width..projection_columns {
                    bf16_write(row, column, if column == hidden_width { 1.0 } else { 0.0 });
                }
            } else {
                for column in 0..projection_columns { *row.add(column) = 0; }
            }
        }
        project_batch(normalized, q_weight, q_bias, query, projection, tokens,
            query_width, hidden_width, projection_columns, projection_columns);
        project_batch(normalized, k_weight, k_bias, key, projection, tokens,
            kv_width, hidden_width, projection_columns, projection_columns);
        project_batch(normalized, v_weight, v_bias, value, projection, tokens,
            kv_width, hidden_width, projection_columns, projection_columns);
        for token in 0..tokens {
            let query_row = query.add(token * query_width);
            let key_row = key.add(token * kv_width);
            let value_row = value.add(token * kv_width);
            let scatter = *scatter.add(token);
            if scatter < 0 {
                for column in 0..query_width { *query_row.add(column) = 0; }
                continue;
            }
            let position = *positions.add(token) as usize;
            rotate(query_row, rope, position, query_heads, head_width);
            rotate(key_row, rope, position, kv_heads, head_width);
            let slot = scatter as usize;
            let block = slot / cache_block_size;
            let in_block = slot % cache_block_size;
            let offset = (block * cache_block_size + in_block) * kv_width;
            for element in 0..kv_width {
                *k_cache.add(offset + element) = *key_row.add(element);
                *v_cache.add(offset + element) = *value_row.add(element);
            }
        }
    }
}

/// Output projection, residual, RMSNorm and MLP. With a non-null
/// `next_gamma`, the closing residual sum also RMS-normalizes into
/// `next_normalized` with that gamma.
unsafe fn post_attention(windows: &mut Windows, weighted_v: *const u16, hidden: *const u16,
    o_weight: *const u16, post_norm: *const u16, up_weight: *const u16,
    gate_weight: *const u16, down_weight: *const u16, output: *mut u16,
    residual: *mut u16, normalized: *mut u16, activated: *mut u16,
    hidden_width: usize, intermediate: usize, query_width: usize, epsilon: f32,
    tokens: usize, next_gamma: *const u16, next_normalized: *mut u16) {
    unsafe {
        let projection = activated.add(tokens * intermediate).cast::<f32>();
        matmul_f32(weighted_v, o_weight, projection, tokens, hidden_width, query_width);
        residual_norm_rows(windows, projection, hidden, post_norm, residual, normalized,
            tokens, hidden_width, epsilon);
        matmul_bf16(normalized, up_weight, activated,
            tokens, intermediate, hidden_width);
        matmul_f32(normalized, gate_weight, projection,
            tokens, intermediate, hidden_width);
        let gate_activation = projection.cast::<u16>();
        silu_f32_to_bf16(projection, gate_activation, tokens * intermediate);
        mul_bf16(gate_activation, activated, activated, tokens * intermediate);
        matmul_f32(activated, down_weight, projection, tokens, hidden_width, intermediate);
        if next_gamma.is_null() {
            add_f32_bf16_to_bf16(projection, residual, output, tokens * hidden_width);
        } else {
            residual_norm_rows(windows, projection, residual, next_gamma, output,
                next_normalized, tokens, hidden_width, epsilon);
        }
    }
}

fn active_prefix(scatter: &[i32]) -> usize {
    let mut end = scatter.len();
    while end > 0 && scatter[end - 1] < 0 { end -= 1; }
    end
}

/// Returns true when `width` bytes at `left` equal those at `right`.
unsafe fn same_bytes(left: *const u8, right: *const u8, width: usize) -> bool {
    unsafe {
        core::slice::from_raw_parts(left, width) == core::slice::from_raw_parts(right, width)
    }
}

/// Smallest `end` whose rows `end - 1..rows` of `(base, width)` all equal the
/// final row. Rows that fit a local window compare through local copies.
/// Each group copy starts at a multiple of `unit` rows, the fewest rows
/// whose bytes fill whole 32-byte blocks, so every copy starts 32-byte
/// aligned past an aligned base; the first group carries the final row,
/// which the comparison window takes from local memory.
unsafe fn trailing_group(windows: &mut Windows, base: *const u8, width: usize,
    rows: usize) -> usize {
    unsafe {
        let mut end = rows;
        let mut unit = 1;
        while unit < 32 && unit * width % 32 != 0 { unit *= 2; }
        if width == 0 || windows.bytes / width < unit {
            while end > 1 && same_bytes(base.add((end - 2) * width),
                base.add((rows - 1) * width), width) {
                end -= 1;
            }
            return end;
        }
        let last = windows.get::<u8>(0);
        let group = windows.get::<u8>(1);
        let span = windows.bytes / width - (unit - 1);
        let mut high = rows;
        while high > 0 {
            let start = high.saturating_sub(span);
            let low = start - start % unit;
            let count = high - low;
            core::ptr::copy_nonoverlapping(base.add(low * width), group, count * width);
            let mut row = high;
            if high == rows {
                core::ptr::copy_nonoverlapping(group.add((count - 1) * width), last, width);
                row = rows - 1;
            }
            // A group whose rows each equal the next one and whose final row
            // equals the last row takes one comparison of the group against
            // itself one row later.
            if same_bytes(group, group.add(width), (count - 1) * width)
                && same_bytes(group.add((count - 1) * width), last, width) {
                end -= row - low;
                high = low;
                continue;
            }
            while row > low {
                row -= 1;
                if !same_bytes(group.add((row - low) * width), last, width) { return end; }
                end -= 1;
            }
            high = low;
        }
        end
    }
}

/// Rows to compute for a row-wise stage. Trailing rows whose bytes equal the
/// final row in every `(base, row_bytes)` input produce that row's outputs,
/// so the result covers the distinct prefix and the first of the trailing
/// group; [`replicate_rows`] supplies the remaining output rows.
unsafe fn leading_rows(windows: &mut Windows, inputs: &[(*const u8, usize)], rows: usize)
    -> usize {
    unsafe {
        if rows <= 1 { return rows; }
        let mut end = 1;
        let mut index = 0;
        while index < inputs.len() && end < rows {
            let (base, width) = inputs[index];
            end = core::cmp::max(end, trailing_group(windows, base, width, rows));
            index += 1;
        }
        end
    }
}

/// Fill rows `computed..rows` with a copy of row `computed - 1`.
/// Each copy doubles the replicated span.
unsafe fn replicate_rows(base: *mut u8, width: usize, computed: usize, rows: usize) {
    unsafe {
        if computed == 0 || computed >= rows { return; }
        let source = base.add((computed - 1) * width);
        let mut filled = computed;
        while filled < rows {
            let count = core::cmp::min(filled + 1 - computed, rows - filled);
            core::ptr::copy_nonoverlapping(source, base.add(filled * width), count * width);
            filled += count;
        }
    }
}

/// Embedding, input normalization, Q/K/V projections, RoPE, and cache writes.
///
/// Words 0..14 contain public inputs in `first_tokenwise` order:
/// 0 embedding_table, 1 input_ids, 2 attn_q_proj_weight, 3 attn_q_proj_bias,
/// 4 attn_k_proj_weight, 5 attn_k_proj_bias, 6 attn_v_proj_weight,
/// 7 attn_v_proj_bias, 8 rope_table, 9 position_ids, 10 kv_scatter_index,
/// 11 k_cache, 12 v_cache, 13 input_norm_weight.
/// Outputs: 14 query_flat, 15 hidden_states.
/// Workspace addresses: 16 normalized[tokens, projection_columns],
/// 17 key[tokens, kv_heads * head_width], 18 value with the key shape, all BF16.
/// Dimensions/scalars: 19 tokens, 20 hidden, 21 query_heads, 22 kv_heads,
/// 23 head_width, 24 epsilon f32 bits, 25 cache_block_size, 26 projection_columns.
/// Word 27 supplies FP32 projection[tokens, max(query_width, kv_width)].
/// The normalized workspace covers projection_columns elements. An extra column
/// represents the homogeneous coordinate for an affine weight matrix.
/// Cache shape: [cache_blocks, cache_block_size, kv_heads, head_width].
/// Scatter entries store flattened physical cache slots; negative entries
/// select padding tokens and leave cache storage untouched.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn first_tokenwise(words: *const u64) {
    unsafe {
        let tokens = word(words, 19) as usize;
        let hidden_width = word(words, 20) as usize;
        let query_heads = word(words, 21) as usize;
        let kv_heads = word(words, 22) as usize;
        let head_width = word(words, 23) as usize;
        let epsilon = f32::from_bits(word(words, 24) as u32);
        let block_size = word(words, 25) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let positions = address::<i32>(words, 9);
        let scatter = address::<i32>(words, 10);
        let active_tokens = active_prefix(core::slice::from_raw_parts(scatter, tokens));
        let query = address::<u16>(words, 14);
        let hidden = address::<u16>(words, 15);
        for token in 0..tokens {
            let current = hidden.add(token * hidden_width);
            let query_row = query.add(token * query_heads * head_width);
            let cache_slot = *scatter.add(token);
            if cache_slot < 0 {
                for column in 0..hidden_width { *current.add(column) = 0; }
                for column in 0..query_heads * head_width { *query_row.add(column) = 0; }
                continue;
            }
            let embedding_row = *ids.add(token) as usize * hidden_width;
            for column in 0..hidden_width {
                *current.add(column) = *embedding.add(embedding_row + column);
            }
        }
        pre_attention(hidden, address(words, 13), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6), address(words, 7),
            address(words, 8), positions, scatter, address(words, 11), address(words, 12),
            query, address(words, 16), address(words, 17), address(words, 18),
            address(words, 27),
            hidden_width, query_heads, kv_heads, head_width, epsilon, block_size,
            word(words, 26) as usize, active_tokens);
    }
}

/// Output projection, residual, dense MLP, then the next layer's Q/K/V and KV writes.
///
/// Words 0..19 contain public inputs in `mid_tokenwise` order:
/// 0 weighted_v, 1 hidden_states, 2 attn_o_proj_weight,
/// 3 post_attention_norm_weight, 4 mlp_up_weight, 5 mlp_gate_weight,
/// 6 mlp_down_weight, 7 attn_q_proj_weight, 8 attn_q_proj_bias,
/// 9 attn_k_proj_weight, 10 attn_k_proj_bias, 11 attn_v_proj_weight,
/// 12 attn_v_proj_bias, 13 rope_table, 14 position_ids, 15 kv_scatter_index,
/// 16 k_cache, 17 v_cache, 18 input_norm_weight.
/// Outputs: 19 query_flat, 20 hidden_states_out.
/// BF16 workspace addresses: 21 residual[tokens, hidden],
/// 22 normalized[tokens, projection_columns],
/// 23 activated storage: BF16 up[tokens, intermediate] followed by
/// FP32 projection[tokens, max(intermediate, hidden)] reused for gate SiLU
/// and output/down projection,
/// 24 key[tokens, kv_heads * head_width], 25 value with the key shape.
/// Dimensions/scalars: 26 tokens, 27 hidden, 28 intermediate, 29 query_heads,
/// 30 kv_heads, 31 head_width, 32 epsilon f32 bits, 33 cache_block_size,
/// 34 projection_columns. The normalized workspace covers projection_columns.
/// Word 35 supplies FP32 projection[tokens, max(query_width, kv_width)].
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn mid_tokenwise(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 26) as usize;
        let hidden_width = word(words, 27) as usize;
        let intermediate = word(words, 28) as usize;
        let query_heads = word(words, 29) as usize;
        let kv_heads = word(words, 30) as usize;
        let head_width = word(words, 31) as usize;
        let epsilon = f32::from_bits(word(words, 32) as u32);
        let block_size = word(words, 33) as usize;
        let query_width = query_heads * head_width;
        let positions = address::<i32>(words, 14);
        let scatter = address::<i32>(words, 15);
        let active_tokens = active_prefix(core::slice::from_raw_parts(scatter, tokens));
        let hidden = address::<u16>(words, 20);
        let query = address::<u16>(words, 19);
        post_attention(&mut windows, address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 4), address(words, 5),
            address(words, 6), hidden, address(words, 21), address(words, 22),
            address(words, 23), hidden_width, intermediate, query_width, epsilon, active_tokens,
            core::ptr::null(), core::ptr::null_mut());
        for token in 0..active_tokens {
            if *scatter.add(token) < 0 {
                let row = hidden.add(token * hidden_width);
                for column in 0..hidden_width { *row.add(column) = 0; }
            }
        }
        for token in active_tokens..tokens {
            let hidden_row = hidden.add(token * hidden_width);
            let query_row = query.add(token * query_width);
            for column in 0..hidden_width { *hidden_row.add(column) = 0; }
            for column in 0..query_width { *query_row.add(column) = 0; }
        }
        pre_attention(hidden, address(words, 18), address(words, 7), address(words, 8),
            address(words, 9), address(words, 10), address(words, 11), address(words, 12),
            address(words, 13), positions, scatter, address(words, 16), address(words, 17),
            query, address(words, 22), address(words, 24), address(words, 25),
            address(words, 35),
            hidden_width, query_heads, kv_heads, head_width, epsilon, block_size,
            word(words, 34) as usize, active_tokens);
    }
}

/// Final output projection, residual, dense MLP, normalization, and vocabulary projection.
///
/// Public inputs: 0 weighted_v, 1 hidden_states, 2 attn_o_proj_weight,
/// 3 post_attention_norm_weight, 4 mlp_up_weight, 5 mlp_gate_weight,
/// 6 mlp_down_weight, 7 final_norm_weight, 8 lm_head_weight.
/// Output: 9 logits[tokens, vocabulary] BF16.
/// BF16 workspace addresses: 10 hidden[tokens, hidden],
/// 11 normalized[tokens, hidden], 12 activated storage for BF16 up
/// [tokens, intermediate] followed by FP32 projection[tokens,max(intermediate,hidden)]
/// reused for FP32 gate SiLU, 13 residual[tokens, hidden].
/// Dimensions/scalars: 14 tokens, 15 hidden, 16 intermediate, 17 query_width,
/// 18 vocabulary, 19 epsilon f32 bits.
/// Bit-identical trailing input pairs share one computed output row. Copying
/// its BF16 bits retains signed zeros and the results of NaN and infinity operands.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn last_tokenwise(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 14) as usize;
        let hidden_width = word(words, 15) as usize;
        let intermediate = word(words, 16) as usize;
        let query_width = word(words, 17) as usize;
        let vocabulary = word(words, 18) as usize;
        let epsilon = f32::from_bits(word(words, 19) as u32);
        let weighted_v = address::<u16>(words, 0);
        let input_hidden = address::<u16>(words, 1);
        let computed_tokens = leading_rows(&mut windows, &[(weighted_v.cast::<u8>(), query_width * 2),
            (input_hidden.cast::<u8>(), hidden_width * 2)], tokens);
        let hidden = address::<u16>(words, 10);
        let normalized = address::<u16>(words, 11);
        post_attention(&mut windows, weighted_v, input_hidden,
            address(words, 2), address(words, 3), address(words, 4), address(words, 5),
            address(words, 6), hidden, address(words, 13), normalized,
            address(words, 12), hidden_width, intermediate, query_width, epsilon, computed_tokens,
            address(words, 7), normalized);
        let logits = address::<u16>(words, 9);
        matmul_bf16(normalized, address(words, 8), logits,
            computed_tokens, vocabulary, hidden_width);
        replicate_rows(logits.cast::<u8>(), vocabulary * 2, computed_tokens, tokens);
    }
}

/// Grouped-query attention over a gathered physical KV cache.
///
/// Public inputs: 0 query[batch * query_size, query_heads * head_width],
/// 1 kv_gather_index[batch, attention_size] i32, 2 k_cache, 3 v_cache,
/// 4 attention_mask[batch, query_size, attention_size] u8 (1 selects a key).
/// Output: 5 output, with the query tensor's shape and BF16 element type.
/// Workspace: word 6 supplies one reusable byte region. With A=attention_size,
/// H=head_width, G=query_heads/kv_heads, and align64(n)=(n+63)&!63, it holds:
/// scores[G,A] FP32 at 0; keys[A,H] BF16 at K=align64(4*G*A);
/// values[H,A] BF16 at V=align64(K+2*A*H);
/// probabilities[G,A] BF16 at P=align64(V+2*A*H).
/// Its byte extent is align64(align64(P+2*G*A)+G*A), including a byte comparison
/// mask reused across tokens and KV heads.
/// Dimensions/scalars: 7 batch, 8 attention_size, 9 kv_cache_size,
/// 10 query_heads, 11 kv_heads, 12 head_width, 13 attention_scale f32 bits,
/// 14 cache_block_size. query_size = attention_size - kv_cache_size.
/// Gather entries store flattened physical cache slots in cache tensors of
/// shape [cache_blocks, cache_block_size, kv_heads, head_width].
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn full_attention(words: *const u64) {
    unsafe {
        let attention_size = word(words, 8) as usize;
        let query_size = attention_size - word(words, 9) as usize;
        attention_separate(address(words, 0), core::ptr::null(), core::ptr::null(),
            address(words, 1), address(words, 1), address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 6),
            word(words, 7) as usize, query_size, attention_size, attention_size,
            word(words, 10) as usize, word(words, 11) as usize, word(words, 12) as usize,
            f32::from_bits(word(words, 13) as u32));
    }
}

/// Ordered FP32 comparison.
#[inline(never)]
pub fn greater_f32(lhs: f32, rhs: f32) -> bool { lhs > rhs }

/// Write one ordered FP32 comparison result per array element.
///
/// # Safety
/// Both arrays cover `length` elements and occupy disjoint storage.
#[inline(never)]
pub unsafe fn greater_values(input: *const f32, output: *mut u8, threshold: f32, length: usize) {
    for index in 0..length {
        unsafe { *output.add(index) = (*input.add(index) > threshold) as u8; }
    }
}

/// Return the earliest strict maximum of a BF16 slice, seeded by its first value.
#[inline(never)]
pub fn first_argmax(values: &[u16]) -> usize {
    if values.is_empty() { return 0; }
    let mut maximum = f32::from_bits(u32::from(values[0]) << 16);
    let mut best = 0;
    let mut token = 1;
    while token < values.len() {
        let score = f32::from_bits(u32::from(unsafe { *values.get_unchecked(token) }) << 16);
        if score > maximum { maximum = score; best = token; }
        token += 1;
    }
    best
}

/// Public inputs: 0 logits[logits_rows, vocabulary] BF16,
/// 1 optional logit_indices[samples] i32. A zero address selects successive
/// rows by sample ordinal. Output: 2 result[samples] i32.
/// Dimensions: 3 samples, 4 vocabulary.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn greedy_sample(words: *const u64) {
    unsafe {
        let logits = address::<u16>(words, 0);
        let indices = address::<i32>(words, 1);
        let output = address::<i32>(words, 2);
        let samples = word(words, 3) as usize;
        let vocabulary = word(words, 4) as usize;
        for sample in 0..samples {
            let selected = if indices.is_null() { sample } else { *indices.add(sample) as usize };
            let row = selected * vocabulary;
            let best = first_argmax(core::slice::from_raw_parts(logits.add(row), vocabulary));
            *output.add(sample) = best as i32;
        }
    }
}

unsafe fn project_with_bias(windows: &mut Windows, input: *const u16, weights: *const u16,
    bias: *const u16, output: *mut u16, projected: *mut f32,
    tokens: usize, outputs: usize, columns: usize) {
    unsafe {
        matmul_f32(input, weights, projected, tokens, outputs, columns);
        add_bias_rows(windows, projected, bias, output, tokens, outputs);
    }
}

unsafe fn pre_attention_separate(windows: &mut Windows, hidden: *const u16,
    norm_weight: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16,
    k_bias: *const u16, v_weight: *const u16, v_bias: *const u16,
    rope: *const u16, positions: *const i32, query: *mut u16,
    key: *mut u16, value: *mut u16, normalized: *mut u16,
    projected: *mut f32, tokens: usize, hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize, epsilon: f32) {
    unsafe {
        normalize_rows(windows, hidden, norm_weight, normalized, tokens, hidden_width, hidden_width,
            epsilon);
        project_and_rotate(windows, normalized, q_weight, q_bias, k_weight, k_bias, v_weight,
            v_bias, rope, positions, query, key, value, projected, tokens, hidden_width,
            query_heads, kv_heads, head_width);
    }
}

/// Q/K/V projections with biases and RoPE of normalized rows.
unsafe fn project_and_rotate(windows: &mut Windows, normalized: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16,
    k_bias: *const u16, v_weight: *const u16, v_bias: *const u16,
    rope: *const u16, positions: *const i32, query: *mut u16,
    key: *mut u16, value: *mut u16, projected: *mut f32, tokens: usize, hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        project_with_bias(windows, normalized, q_weight, q_bias, query, projected,
            tokens, query_width, hidden_width);
        project_with_bias(windows, normalized, k_weight, k_bias, key, projected,
            tokens, kv_width, hidden_width);
        project_with_bias(windows, normalized, v_weight, v_bias, value, projected,
            tokens, kv_width, hidden_width);
        rotate_rows(windows, query, rope, positions, tokens, query_heads, head_width);
        rotate_rows(windows, key, rope, positions, tokens, kv_heads, head_width);
    }
}

/// Fill the trailing output rows of a row-wise stage from its last computed row.
unsafe fn replicate_outputs(words: *const u64, first: usize, widths: [usize; 4],
    computed: usize, rows: usize) {
    unsafe {
        let mut index = 0;
        while index < widths.len() {
            replicate_rows(address(words, first + index), widths[index], computed, rows);
            index += 1;
        }
    }
}

/// Decoder input stage with separate query, key, value, and hidden outputs.
///
/// Inputs 0..8: embedding, ids, input gamma, Q weight, Q bias, K weight,
/// V weight, rotary coefficients, positions. Outputs 9..12: Q, K, V, hidden.
/// Words 13/14 supply constant K/V bias tensors. Workspaces 15/16 contain
/// BF16 normalized[tokens,hidden] and FP32 projected[tokens,max(Q,KV)].
/// Words 17..22: tokens, hidden, query heads, KV heads, head width, epsilon bits.
/// Every output row depends on its id and position only, so trailing rows
/// with the final row's id and position copy that row's outputs.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn first_tokenwise_separate(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 17) as usize;
        let hidden_width = word(words, 18) as usize;
        let query_heads = word(words, 19) as usize;
        let kv_heads = word(words, 20) as usize;
        let head_width = word(words, 21) as usize;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let hidden = address::<u16>(words, 12);
        let rows = leading_rows(&mut windows, &[(ids.cast::<u8>(), 4), (address::<u8>(words, 8), 4)], tokens);
        let ids = staged_indices(&windows, 0, ids, rows);
        for token in 0..rows {
            let row = *ids.add(token) as usize * hidden_width;
            core::ptr::copy_nonoverlapping(embedding.add(row),
                hidden.add(token * hidden_width), hidden_width);
        }
        pre_attention_separate(&mut windows, hidden, address(words, 2), address(words, 3),
            address(words, 4), address(words, 5), address(words, 13),
            address(words, 6), address(words, 14), address(words, 7),
            address(words, 8), address(words, 9), address(words, 10),
            address(words, 11), address(words, 15), address(words, 16),
            rows, hidden_width, query_heads, kv_heads, head_width,
            f32::from_bits(word(words, 22) as u32));
        replicate_outputs(words, 9, [query_heads * head_width * 2, kv_heads * head_width * 2,
            kv_heads * head_width * 2, hidden_width * 2], rows, tokens);
    }
}

/// Decoder middle stage with separate query, key, value, and hidden outputs.
///
/// Inputs 0..15: weighted V, O weight, hidden, post gamma, gate, up, down,
/// input gamma, Q weight, Q bias, K weight, K bias, V weight, V bias,
/// rotary coefficients, positions. Outputs 16..19: Q, K, V, hidden.
/// Workspaces 20..23: residual BF16[tokens,hidden], normalized with the same
/// shape, activated 2*tokens*intermediate + 4*tokens*max(intermediate,hidden)
/// bytes, projected FP32[tokens,max(Q,KV)].
/// Words 24..30: tokens, hidden, intermediate, query heads, KV heads,
/// head width, epsilon bits. Every output row depends on its weighted V,
/// hidden and position rows, so trailing rows equal to the final row in all
/// three copy that row's outputs.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn mid_tokenwise_separate(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 24) as usize;
        let hidden_width = word(words, 25) as usize;
        let intermediate = word(words, 26) as usize;
        let query_heads = word(words, 27) as usize;
        let kv_heads = word(words, 28) as usize;
        let head_width = word(words, 29) as usize;
        let epsilon = f32::from_bits(word(words, 30) as u32);
        let query_width = query_heads * head_width;
        let hidden = address::<u16>(words, 19);
        let rows = leading_rows(&mut windows, &[(address::<u8>(words, 0), query_width * 2),
            (address::<u8>(words, 2), hidden_width * 2), (address::<u8>(words, 15), 4)], tokens);
        let normalized = address::<u16>(words, 21);
        post_attention(&mut windows, address(words, 0), address(words, 2),
            address(words, 1), address(words, 3), address(words, 5),
            address(words, 4), address(words, 6), hidden, address(words, 20),
            normalized, address(words, 22), hidden_width, intermediate,
            query_width, epsilon, rows, address(words, 7), normalized);
        project_and_rotate(&mut windows, normalized, address(words, 8),
            address(words, 9), address(words, 10), address(words, 11),
            address(words, 12), address(words, 13), address(words, 14),
            address(words, 15), address(words, 16), address(words, 17),
            address(words, 18), address(words, 23),
            rows, hidden_width, query_heads, kv_heads, head_width);
        replicate_outputs(words, 16, [query_width * 2, kv_heads * head_width * 2,
            kv_heads * head_width * 2, hidden_width * 2], rows, tokens);
    }
}

/// Final decoder stage with weighted V, O weight, hidden, post gamma,
/// gate, up, down, final gamma, and vocabulary weights in words 0..8.
/// Output 9, workspaces 10..13, and dimensions 14..19 follow last_tokenwise.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn last_tokenwise_separate(words: *const u64) {
    unsafe {
        let mut args = [0_u64; 20];
        for index in 0..20 { args[index] = word(words, index); }
        args[1] = word(words, 2);
        args[2] = word(words, 1);
        args[4] = word(words, 5);
        args[5] = word(words, 4);
        last_tokenwise(args.as_ptr());
    }
}

unsafe fn attention_separate(query: *const u16, current_key: *const u16,
    current_value: *const u16, k_gather: *const i32, v_gather: *const i32,
    k_cache: *const u16, v_cache: *const u16, mask: *const u8,
    output: *mut u16, workspace: *mut u8, batch: usize, query_size: usize,
    attention_size: usize, prefix: usize, query_heads: usize, kv_heads: usize, head_width: usize,
    scale: f32) {
    unsafe {
        let head_group = query_heads / kv_heads;
        let group_elements = head_group * attention_size;
        let scores = workspace.cast::<f32>();
        let key_offset = (group_elements * 4 + 63) & !63;
        let value_offset = (key_offset + attention_size * head_width * 2 + 63) & !63;
        let probability_offset = (value_offset + attention_size * head_width * 2 + 63) & !63;
        let packed_keys = workspace.add(key_offset).cast::<u16>();
        let packed_values = workspace.add(value_offset).cast::<u16>();
        let probabilities = workspace.add(probability_offset).cast::<u16>();
        let score_mask_offset = (probability_offset + group_elements * 2 + 63) & !63;
        let score_mask = workspace.add(score_mask_offset);
        for batch_index in 0..batch {
            for kv_head in 0..kv_heads {
                for sequence in 0..attention_size {
                    let (key_row, value_row) = if sequence < prefix {
                        let index = batch_index * prefix + sequence;
                        let key_slot = *k_gather.add(index);
                        let value_slot = *v_gather.add(index);
                        let key_row = if key_slot >= 0 {
                            k_cache.add((key_slot as usize * kv_heads + kv_head) * head_width)
                        } else { core::ptr::null() };
                        let value_row = if value_slot >= 0 {
                            v_cache.add((value_slot as usize * kv_heads + kv_head) * head_width)
                        } else { core::ptr::null() };
                        (key_row, value_row)
                    } else {
                        let token = batch_index * query_size + sequence - prefix;
                        (current_key.add((token * kv_heads + kv_head) * head_width),
                            current_value.add((token * kv_heads + kv_head) * head_width))
                    };
                    for column in 0..head_width {
                        *packed_keys.add(sequence * head_width + column) =
                            if key_row.is_null() { 0 } else { *key_row.add(column) };
                        *packed_values.add(column * attention_size + sequence) =
                            if value_row.is_null() { 0 } else { *value_row.add(column) };
                    }
                }
                let mut uniform_row: *mut u16 = core::ptr::null_mut();
                for token in 0..query_size {
                    let token_row = batch_index * query_size + token;
                    let query_offset = (token_row * query_heads + kv_head * head_group) * head_width;
                    let mut has_key = false;
                    for sequence in 0..attention_size {
                        let available = sequence >= prefix ||
                            (*k_gather.add(batch_index * prefix + sequence) >= 0 &&
                                *v_gather.add(batch_index * prefix + sequence) >= 0);
                        if available && *mask.add(token_row * attention_size + sequence) != 0 {
                            has_key = true;
                            break;
                        }
                    }
                    if !has_key {
                        if uniform_row.is_null() {
                            for sequence in 0..attention_size { *scores.add(sequence) = 1.0; }
                            divide_f32_to_bf16(scores, probabilities,
                                attention_size as f32, attention_size);
                            uniform_row = output.add(query_offset);
                            matmul_bf16(probabilities, packed_values, uniform_row,
                                1, head_width, attention_size);
                        }
                        for group_head in 0..head_group {
                            let row = output.add(query_offset + group_head * head_width);
                            if row != uniform_row {
                                core::ptr::copy_nonoverlapping(uniform_row, row, head_width);
                            }
                        }
                        continue;
                    }
                    matmul_f32(query.add(query_offset), packed_keys, scores,
                        head_group, attention_size, head_width);
                    scale_f32(scores, scores, scale, group_elements);
                    divide_f32_to_bf16(scores, probabilities, 1.0, group_elements);
                    for group_head in 0..head_group {
                        for sequence in 0..attention_size {
                            let available = sequence >= prefix ||
                                (*k_gather.add(batch_index * prefix + sequence) >= 0 &&
                                    *v_gather.add(batch_index * prefix + sequence) >= 0);
                            let enabled = *mask.add(token_row * attention_size + sequence) != 0;
                            let element = group_head * attention_size + sequence;
                            *score_mask.add(element) = (available && enabled) as u8;
                            *scores.add(element) = bf16_read(probabilities, element);
                        }
                        let row_scores = scores.add(group_head * attention_size);
                        let row_mask = score_mask.add(group_head * attention_size);
                        for sequence in 0..attention_size {
                            if *row_mask.add(sequence) == 0 {
                                *row_scores.add(sequence) = f32::from_bits(0xff7f0000);
                            }
                        }
                        let maximum = max_values(core::slice::from_raw_parts(row_scores, attention_size));
                        if greater_f32(maximum, f32::NEG_INFINITY) {
                            subtract_f32(row_scores, row_scores, maximum, attention_size);
                        }
                    }
                    exp_values(core::slice::from_raw_parts_mut(scores, group_elements));
                    for group_head in 0..head_group {
                        let row_scores = scores.add(group_head * attention_size);
                        let row_probabilities = probabilities.add(group_head * attention_size);
                        let denominator = sum_values(core::slice::from_raw_parts(row_scores, attention_size));
                        if greater_f32(denominator, 0.0) {
                            divide_f32_to_bf16(row_scores, row_probabilities, denominator, attention_size);
                        } else {
                            for sequence in 0..attention_size {
                                *row_probabilities.add(sequence) = 0;
                            }
                        }
                    }
                    matmul_bf16(probabilities, packed_values, output.add(query_offset),
                        head_group, head_width, attention_size);
                }
            }
        }
    }
}

unsafe fn scatter_key_value(key: *const u16, value: *const u16,
    k_scatter: *const i32, v_scatter: *const i32, k_cache: *mut u16,
    v_cache: *mut u16, tokens: usize, kv_width: usize, block_size: usize) {
    unsafe {
        scatter_runs(key, k_scatter, k_cache, tokens, kv_width, block_size);
        scatter_runs(value, v_scatter, v_cache, tokens, kv_width, block_size);
    }
}

/// Write rows to their cache slots; tokens with consecutive slots move as one run.
unsafe fn scatter_runs(rows: *const u16, scatter: *const i32, cache: *mut u16,
    tokens: usize, kv_width: usize, block_size: usize) {
    unsafe {
        let mut token = 0;
        while token < tokens {
            let slot = *scatter.add(token);
            if slot < 0 {
                token += 1;
                continue;
            }
            let mut count = 1;
            while token + count < tokens && *scatter.add(token + count) == slot + count as i32 {
                count += 1;
            }
            let slot = slot as usize;
            let offset = (slot / block_size * block_size + slot % block_size) * kv_width;
            core::ptr::copy_nonoverlapping(rows.add(token * kv_width), cache.add(offset),
                count * kv_width);
            token += count;
        }
    }
}

/// Cache writes of the leading tokens: trailing tokens whose key, value and
/// both slots equal the final token's repeat its write, which leaves the
/// cache exactly as the full sequence of writes does.
unsafe fn scatter_rows(windows: &mut Windows, key: *const u16, value: *const u16, k_scatter: *const i32,
    v_scatter: *const i32, k_cache: *mut u16, v_cache: *mut u16, tokens: usize,
    kv_width: usize, block_size: usize) {
    unsafe {
        let rows = leading_rows(windows, &[(k_scatter.cast::<u8>(), 4), (v_scatter.cast::<u8>(), 4),
            (key.cast::<u8>(), kv_width * 2), (value.cast::<u8>(), kv_width * 2)], tokens);
        let k_scatter = staged_indices(windows, 0, k_scatter, rows);
        let v_scatter = staged_indices(windows, 1, v_scatter, rows);
        scatter_key_value(key, value, k_scatter, v_scatter, k_cache, v_cache, rows,
            kv_width, block_size);
    }
}

/// Attention probabilities of `rows` query rows of `heads` heads. Row
/// (t, h) reads the FP32 scores `scores[(t·heads + h)·positions·kv_heads +
/// p·kv_heads + g]` (g = h / (heads / kv_heads)) of positions p <
/// `positions`: each score scales by `scale` and rounds to BF16, a zero mask
/// byte `mask[t·positions + p]` takes the BF16 floor, the row maximum in
/// position order is subtracted, the exponentials overwrite the scores, and
/// their position-order sum divides each into the BF16
/// `probabilities[(t·heads + h)·kv_heads·positions + g·positions + p]`; the
/// row's other KV-head blocks hold +0. A token row without an enabled
/// position takes the uniform BF16(1/positions). These are the source
/// attention's values for a sequence without a cache prefix.
///
/// # Safety
/// The pointers cover the extents above; scores are writable.
#[inline(never)]
pub unsafe fn softmax_rows(scores: *mut f32, mask: *const u8, probabilities: *mut u16,
    rows: usize, heads: usize, kv_heads: usize, positions: usize, scale: f32) {
    unsafe {
        let group = heads / kv_heads;
        let score_row = positions * kv_heads;
        for token in 0..rows {
            let line = mask.add(token * positions);
            let mut enabled = false;
            for position in 0..positions {
                if *line.add(position) != 0 { enabled = true; }
            }
            for head in 0..heads {
                let query_row = token * heads + head;
                let row = scores.add(query_row * score_row + head / group);
                let full = probabilities.add(query_row * score_row);
                for position in 0..score_row { *full.add(position) = 0; }
                let target = full.add(head / group * positions);
                if !enabled {
                    let uniform = bf16_bits(1.0 / positions as f32);
                    for position in 0..positions { *target.add(position) = uniform; }
                    continue;
                }
                let mut maximum = f32::NEG_INFINITY;
                for position in 0..positions {
                    let cell = row.add(position * kv_heads);
                    let value = if *line.add(position) != 0 { bf16_round(*cell * scale) }
                        else { f32::from_bits(0xff7f_0000) };
                    *cell = value;
                    if value > maximum { maximum = value; }
                }
                let offset = if maximum > f32::NEG_INFINITY { maximum } else { 0.0 };
                let mut denominator = 0.0_f32;
                for position in 0..positions {
                    let cell = row.add(position * kv_heads);
                    let value = wasm_direct_core::math::elementary::exp(*cell - offset);
                    *cell = value;
                    denominator += value;
                }
                for position in 0..positions {
                    let value = *row.add(position * kv_heads);
                    *target.add(position) = if denominator > 0.0 {
                        bf16_bits(value / denominator)
                    } else { 0 };
                }
            }
        }
    }
}

/// `target[c·target_stride + r] = source[r·source_stride + c]` for r < rows
/// and c < columns: the transpose of a strided BF16 matrix.
///
/// # Safety
/// Source and target cover the strided extents and occupy disjoint storage.
#[inline(never)]
pub unsafe fn transpose_bf16(source: *const u16, target: *mut u16, rows: usize, columns: usize,
    source_stride: usize, target_stride: usize) {
    unsafe {
        for row in 0..rows {
            for column in 0..columns {
                *target.add(column * target_stride + row) = *source.add(row * source_stride + column);
            }
        }
    }
}

/// Byte offsets of the dense prefill workspace for `rows` query rows over
/// `positions` key positions: scores, probabilities, transposed values and
/// the total.
fn dense_layout(rows: usize, positions: usize, query_heads: usize, kv_heads: usize,
    head_width: usize) -> [usize; 4] {
    let align = |bytes: usize| (bytes + 255) & !255;
    let query_rows = rows * query_heads;
    let probabilities = align(query_rows * positions * kv_heads * 4);
    let transposed = probabilities + align(query_rows * kv_heads * positions * 2);
    [0, probabilities, transposed, transposed + align(head_width * kv_heads * positions * 2)]
}

/// Prefill attention of one sequence as dense contractions: FP32 scores of
/// every query row against every key row, per-row probabilities in the row's
/// KV-head block of `[kv, positions]` (+0 elsewhere), and their BF16 product
/// with the values transposed to `[head_width, kv·positions]`, which lands
/// in the output rows. A workspace of fewer bytes than the layout, or values
/// that the staging windows do not hold, return false with the output
/// untouched.
unsafe fn dense_prefill(windows: &mut Windows, query: *const u16, key: *const u16,
    value: *const u16, mask: *const u8, output: *mut u16, workspace: *mut u8,
    workspace_bytes: usize, rows: usize, positions: usize, query_heads: usize,
    kv_heads: usize, head_width: usize, scale: f32) -> bool {
    unsafe {
        let layout = dense_layout(rows, positions, query_heads, kv_heads, head_width);
        let kv_width = kv_heads * head_width;
        let query_rows = rows * query_heads;
        let key_rows = positions * kv_heads;
        if rows == 0 || query_heads % kv_heads != 0 || key_rows % 64 != 0 || head_width % 64 != 0
            || layout[3] > workspace_bytes || positions * kv_width * 2 > windows.bytes
            || head_width * key_rows * 2 > windows.bytes { return false; }
        let scores = workspace.cast::<f32>();
        let probabilities = workspace.add(layout[1]).cast::<u16>();
        let transposed = workspace.add(layout[2]).cast::<u16>();
        matmul_f32(query, key, scores, query_rows, key_rows, head_width);
        softmax_rows(scores, mask, probabilities, rows, query_heads, kv_heads, positions, scale);
        // Values [positions, kv, H] to [H, kv·positions].
        let staged_values = windows.get::<u16>(0);
        let staged_transposed = windows.get::<u16>(1);
        core::ptr::copy_nonoverlapping(value, staged_values, positions * kv_width);
        for kv in 0..kv_heads {
            transpose_bf16(staged_values.add(kv * head_width), staged_transposed.add(kv * positions),
                positions, head_width, kv_width, key_rows);
        }
        core::ptr::copy_nonoverlapping(staged_transposed, transposed, head_width * key_rows);
        matmul_bf16(probabilities, transposed, output, query_rows, head_width, key_rows);
        true
    }
}

/// Prefill attention over separate current key/value tensors and cache writes.
///
/// Inputs 0..7: Q, K, V, K scatter, K cache, V scatter, V cache, Bool mask.
/// Output 8 is weighted V; workspace 9 uses the full_attention byte layout.
/// Words 10..16: batch, query size, query heads, KV heads, head width,
/// attention scale bits, cache block size. Word 17 holds the workspace bytes
/// that the dense single-sequence path may use (zero keeps the row path).
/// Attention size equals query size.
/// A single sequence's output row depends on its query and mask rows and the
/// shared keys and values, so trailing rows equal to the final row in both
/// copy that row's output.
///
/// # Safety
/// The caller supplies live extents, separate outputs, and cache destinations.
pub fn prefill_attention(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; ATTENTION_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 2);
        let batch = word(words, 10) as usize;
        let query_size = word(words, 11) as usize;
        let query_heads = word(words, 12) as usize;
        let kv_heads = word(words, 13) as usize;
        let head_width = word(words, 14) as usize;
        let query_width = query_heads * head_width;
        let scale = f32::from_bits(word(words, 15) as u32);
        let rows = if batch == 1 {
            leading_rows(&mut windows, &[(address::<u8>(words, 0), query_width * 2),
                (address::<u8>(words, 7), query_size)], query_size)
        } else { query_size };
        let dense = batch == 1 && dense_prefill(&mut windows, address(words, 0),
            address(words, 1), address(words, 2), address(words, 7), address(words, 8),
            address(words, 9), word(words, 17) as usize, rows, query_size, query_heads,
            kv_heads, head_width, scale);
        if !dense {
            attention_separate(address(words, 0), address(words, 1), address(words, 2),
                core::ptr::null(), core::ptr::null(), address(words, 4), address(words, 6),
                address(words, 7), address(words, 8), address(words, 9), batch, rows,
                query_size, 0, query_heads, kv_heads, head_width, scale);
        }
        if batch == 1 {
            replicate_rows(address(words, 8), query_width * 2, rows, query_size);
        }
        scatter_rows(&mut windows, address(words, 1), address(words, 2),
            address(words, 3), address(words, 5), address(words, 4), address(words, 6),
            batch * query_size, kv_heads * head_width, word(words, 16) as usize);
    }
}

/// Decode attention appends current K/V after independent gathered cache prefixes.
///
/// Inputs 0..9: Q, K, V, K gather, K cache, V gather, V cache,
/// K scatter, V scatter, Bool mask. Output 10 is weighted V; workspace 11
/// uses the full_attention byte layout. Words 12..18: batch, attention size,
/// query heads, KV heads, head width, attention scale bits, cache block size.
/// Query size is1; each gather covers [batch, attention_size-1].
/// Every output row depends on its Q, K, V, gather and mask rows, so
/// trailing batch rows equal to the final row in all six copy that row's
/// output.
///
/// # Safety
/// The caller supplies live extents, separate outputs, and cache destinations.
pub fn decode_attention(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; ATTENTION_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 2);
        let batch = word(words, 12) as usize;
        let attention_size = word(words, 13) as usize;
        let query_heads = word(words, 14) as usize;
        let kv_heads = word(words, 15) as usize;
        let head_width = word(words, 16) as usize;
        let query_bytes = query_heads * head_width * 2;
        let kv_bytes = kv_heads * head_width * 2;
        let prefix = attention_size - 1;
        let rows = leading_rows(&mut windows, &[(address::<u8>(words, 0), query_bytes),
            (address::<u8>(words, 9), attention_size), (address::<u8>(words, 3), prefix * 4),
            (address::<u8>(words, 5), prefix * 4), (address::<u8>(words, 1), kv_bytes),
            (address::<u8>(words, 2), kv_bytes)], batch);
        attention_separate(address(words, 0), address(words, 1), address(words, 2),
            address(words, 3), address(words, 5), address(words, 4), address(words, 6),
            address(words, 9), address(words, 10), address(words, 11), rows, 1,
            attention_size, prefix, query_heads, kv_heads, head_width,
            f32::from_bits(word(words, 17) as u32));
        replicate_rows(address(words, 10), query_bytes, rows, batch);
        scatter_rows(&mut windows, address(words, 1), address(words, 2),
            address(words, 7), address(words, 8), address(words, 4), address(words, 6),
            batch, kv_heads * head_width, word(words, 18) as usize);
    }
}
