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
pub unsafe fn mul_f32_bf16_to_bf16(lhs: *const f32, rhs: *const u16,
    output: *mut u16, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element, *lhs.add(element) * bf16_read(rhs, element));
        }
    }
}

/// The BF16 SiLU product of an FP32 gate product and BF16 up values:
/// `bf16(bf16(silu(gate)) · up)`.
///
/// # Safety
/// All pointers cover `length` elements. Output may equal `up` and occupies
/// storage disjoint from `gate`.
#[inline(never)]
pub unsafe fn silu_mul_bf16(gate: *const f32, up: *const u16, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            let gate = *gate.add(element);
            let sigmoid = 1.0 / (1.0 + Portable.exp(-gate));
            bf16_write(output, element, bf16_round(sigmoid * gate) * bf16_read(up, element));
        }
    }
}

/// The BF16 SiLU product of FP32 gate and up products:
/// `bf16(bf16(silu(gate)) · bf16(up))`, each product rounded to BF16 first.
///
/// # Safety
/// All pointers cover `length` elements; output occupies storage disjoint
/// from both inputs.
#[inline(never)]
pub unsafe fn silu_product_bf16(gate: *const f32, up: *const f32, output: *mut u16,
    length: usize) {
    unsafe {
        for element in 0..length {
            let gate = *gate.add(element);
            let sigmoid = 1.0 / (1.0 + Portable.exp(-gate));
            bf16_write(output, element,
                bf16_round(sigmoid * gate) * bf16_round(*up.add(element)));
        }
    }
}

/// Multiplies FP32 arrays and stores round-to-nearest-even BF16 results.
///
/// # Safety
/// Inputs cover `length` FP32 elements. Output covers `length` BF16 elements
/// and occupies storage disjoint from both input arrays.
#[inline(never)]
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

/// Reciprocal root-mean-square of one BF16 row with an FP32 additive
/// offset, summed in the reference accelerator's order. The row splits into
/// `partials` contiguous column ranges of `width / partials` columns, the
/// last range taking the remainder. A range sums its FP32 squares in column
/// order, or, with `mirrored` at 1, sums four-column blocks as
/// `(s0 + s3) + (s1 + s2)` in block order with leftover columns after them.
/// Range sum `p` contributes `p / width + epsilon / partials`; the
/// contributions add in range order and the result is `1 / sqrt(total)`.
///
/// # Safety
/// Input covers `width` BF16 elements; `width` and `partials` are positive.
#[inline(never)]
pub unsafe fn rms_inverse(input: *const u16, width: usize, epsilon: f32, partials: usize,
    mirrored: usize) -> f32 {
    unsafe {
        let span = width / partials;
        let offset = epsilon / partials as f32;
        let mut total = 0.0_f32;
        let mut partial = 0;
        while partial < partials {
            let start = partial * span;
            let end = if partial + 1 == partials { width } else { start + span };
            let mut sum = 0.0_f32;
            let mut column = start;
            if mirrored != 0 {
                while column + 4 <= end {
                    let a = bf16_read(input, column);
                    let b = bf16_read(input, column + 1);
                    let c = bf16_read(input, column + 2);
                    let d = bf16_read(input, column + 3);
                    sum += (a * a + d * d) + (b * b + c * c);
                    column += 4;
                }
            }
            while column < end {
                let value = bf16_read(input, column);
                sum += value * value;
                column += 1;
            }
            total += sum / width as f32 + offset;
            partial += 1;
        }
        1.0 / wasm_direct_core::math::elementary::sqrt(total)
    }
}

/// RMSNorm sites of the decoder stages: layer 0's input, each layer's
/// post-attention residual, the input of layers after the first, and the
/// final hidden row.
#[derive(Clone, Copy)]
enum Site { Input, Attention, Next, Final }

/// Square-sum ranges `(partials, mirrored)` of an RMSNorm site in the
/// reference accelerator's arithmetic. Single-row steps (decode) and
/// multi-row steps (prefill) partition the rows differently.
fn partition(site: Site, decode: bool) -> (usize, usize) {
    match (site, decode) {
        (Site::Input, true) => (16, 0),
        (Site::Input, false) | (Site::Next, _) => (16, 1),
        (Site::Attention, true) => (32, 0),
        (Site::Final, true) => (64, 0),
        (Site::Attention | Site::Final, false) => (4, 0),
    }
}

/// RMS-normalize one BF16 row with the reference rounding: the FP32 product
/// of each element and the row's reciprocal RMS multiplies the BF16 gamma
/// in FP32 and rounds once to BF16.
unsafe fn normalize(input: *const u16, weight: *const u16, output: *mut u16,
    width: usize, epsilon: f32, ranges: (usize, usize)) {
    unsafe { rms_norm_rows(input, weight, output, 1, width, epsilon, ranges.0, ranges.1); }
}

/// RMS-normalize `rows` contiguous BF16 rows of `width` elements: each row's
/// [`rms_inverse`] over `(partials, mirrored)` scales the row in FP32, the
/// FP32 product multiplies the BF16 gamma row in FP32, and the result rounds
/// once to BF16.
///
/// # Safety
/// Input and output cover `rows * width` elements; gamma covers `width`.
/// Output equals input or occupies disjoint storage.
#[inline(never)]
pub unsafe fn rms_norm_rows(input: *const u16, gamma: *const u16, output: *mut u16,
    rows: usize, width: usize, epsilon: f32, partials: usize, mirrored: usize) {
    unsafe {
        for row in 0..rows {
            let source = input.add(row * width);
            let target = output.add(row * width);
            let inverse = rms_inverse(source, width, epsilon, partials, mirrored);
            scale_gamma_bf16(source, gamma, target, inverse, width);
        }
    }
}

/// `output[c] = bf16((input[c] · scale) · gamma[c])` with both products in
/// FP32 and one rounding.
///
/// # Safety
/// Each pointer covers `length` elements. Output equals input or occupies
/// disjoint storage.
#[inline(never)]
pub unsafe fn scale_gamma_bf16(input: *const u16, gamma: *const u16, output: *mut u16,
    scale: f32, length: usize) {
    unsafe {
        for element in 0..length {
            bf16_write(output, element,
                bf16_read(input, element) * scale * bf16_read(gamma, element));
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

/// Copy the `row_bytes` bytes at `row` into `count` consecutive rows at
/// `rows`.
///
/// # Safety
/// `row` covers `row_bytes` bytes apart from the `count · row_bytes` bytes
/// at `rows`.
#[inline(never)]
pub unsafe fn fill_rows(row: *const u8, rows: *mut u8, row_bytes: usize, count: usize) {
    unsafe {
        if count == 0 { return; }
        core::ptr::copy_nonoverlapping(row, rows, row_bytes);
        // Each copy doubles the filled span.
        let mut filled = 1;
        while filled < count {
            let copies = core::cmp::min(filled, count - filled);
            core::ptr::copy_nonoverlapping(rows, rows.add(filled * row_bytes),
                copies * row_bytes);
            filled += copies;
        }
    }
}

/// Copy `count` rows of `row_bytes` bytes from rows `source_stride` bytes
/// apart at `source` to rows `row_stride` bytes apart at `rows`.
///
/// # Safety
/// Both row sets cover their strides over `count` rows and occupy separate
/// storage.
#[inline(never)]
pub unsafe fn copy_rows(source: *const u8, source_stride: usize, rows: *mut u8,
    row_stride: usize, row_bytes: usize, count: usize) {
    unsafe {
        let mut index = 0;
        while index < count {
            core::ptr::copy_nonoverlapping(source.add(index * source_stride),
                rows.add(index * row_stride), row_bytes);
            index += 1;
        }
    }
}

/// Fill `copies` consecutive rows at `destination` with the `width`-element
/// row at `source`.
unsafe fn repeat_row(source: *const u16, destination: *mut u16, width: usize, copies: usize) {
    unsafe { fill_rows(source.cast::<u8>(), destination.cast::<u8>(), width * 2, copies); }
}

/// Rows from which a contiguous RMSNorm runs as one call over the rows in
/// place: one slice of eight rows on the vector unit.
const DIRECT_NORM_ROWS: usize = 8;

/// RMS-normalize `rows` contiguous BF16 rows of `width` elements into rows
/// `output_stride` elements apart. Contiguous outputs of at least
/// [`DIRECT_NORM_ROWS`] rows take one call over the rows in place; other
/// rows pass through local windows in groups of nearly equal size and read
/// gamma in place; each group's results go straight to contiguous output
/// rows, its input filling windows 1 and 2, or through a local copy in
/// window 2 to strided ones.
unsafe fn normalize_rows(windows: &mut Windows, input: *const u16, weight: *const u16,
    output: *mut u16, rows: usize, width: usize, output_stride: usize, epsilon: f32,
    ranges: (usize, usize)) {
    unsafe {
        if output_stride == width && rows >= DIRECT_NORM_ROWS {
            rms_norm_rows(input, weight, output, rows, width, epsilon, ranges.0, ranges.1);
            return;
        }
        if width * 2 > windows.bytes || rows == 0 {
            for row in 0..rows {
                normalize(input.add(row * width), weight, output.add(row * output_stride),
                    width, epsilon, ranges);
            }
            return;
        }
        let staged_input = windows.get::<u16>(1);
        let staged_output = windows.get::<u16>(2);
        // Windows 1 and 2 are adjacent.
        let span = if output_stride == width { 2 * windows.bytes } else { windows.bytes };
        let widest = core::cmp::min(span / (width * 2), rows);
        let group = rows.div_ceil(rows.div_ceil(widest));
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            core::ptr::copy_nonoverlapping(input.add(row * width), staged_input, count * width);
            if output_stride == width {
                rms_norm_rows(staged_input, weight, output.add(row * width), count, width,
                    epsilon, ranges.0, ranges.1);
            } else {
                rms_norm_rows(staged_input, weight, staged_output, count, width, epsilon,
                    ranges.0, ranges.1);
                store_rows(staged_output, output.add(row * output_stride), count, width,
                    output_stride);
            }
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

/// `sum = bf16(projected + residual)` of BF16 rows into `sums`, then the
/// RMSNorm of `sum` over `ranges` into `normalized`, over `rows` rows of
/// `width` elements. Rows that fit one local window pass through local
/// copies; more rows take one sum over every element and normalize through
/// local copies of row groups.
unsafe fn residual_norm_rows(windows: &mut Windows, projected: *const u16,
    residual: *const u16, weight: *const u16, sums: *mut u16, normalized: *mut u16,
    rows: usize, width: usize, epsilon: f32, ranges: (usize, usize)) {
    unsafe {
        if rows * width * 2 <= windows.bytes {
            residual_norm_staged(windows, projected, residual, weight, sums, normalized,
                rows, width, epsilon, ranges);
            return;
        }
        add_bf16(projected, residual, sums, rows * width);
        normalize_rows(windows, sums, weight, normalized, rows, width, width, epsilon, ranges);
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

/// `sum = bf16(projected + residual)` of BF16 rows into `sums`, then the
/// RMSNorm of `sum` over `ranges` into `normalized`, over `rows` rows of
/// `width` elements. Row groups pass through local copies of both addends;
/// gamma moves once to window 0 after the group's addend rows.
unsafe fn residual_norm_staged(windows: &mut Windows, projected: *const u16,
    residual: *const u16, weight: *const u16, sums: *mut u16, normalized: *mut u16,
    rows: usize, width: usize, epsilon: f32, ranges: (usize, usize)) {
    unsafe {
        let gamma_at = |group: usize| (group * width * 2 + 63) & !63;
        if gamma_at(1) + width * 2 > windows.bytes {
            add_bf16(projected, residual, sums, rows * width);
            for row in 0..rows {
                normalize(sums.add(row * width), weight, normalized.add(row * width),
                    width, epsilon, ranges);
            }
            return;
        }
        let staged_projected = windows.get::<u16>(0);
        let staged_sum = windows.get::<u16>(1);
        let staged_normalized = windows.get::<u16>(2);
        let mut group = core::cmp::min(windows.bytes / (width * 2), rows);
        while gamma_at(group) + width * 2 > windows.bytes { group -= 1; }
        let staged_gamma = windows.get::<u8>(0).add(gamma_at(group)).cast::<u16>();
        core::ptr::copy_nonoverlapping(weight, staged_gamma, width);
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            core::ptr::copy_nonoverlapping(projected.add(row * width), staged_projected,
                count * width);
            core::ptr::copy_nonoverlapping(residual.add(row * width), staged_sum, count * width);
            add_bf16(staged_projected, staged_sum, staged_sum, count * width);
            core::ptr::copy_nonoverlapping(staged_sum, sums.add(row * width), count * width);
            rms_norm_rows(staged_sum, staged_gamma, staged_normalized, count, width, epsilon,
                ranges.0, ranges.1);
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

/// Rotate, in place, `rows` rows of each `(values, heads)` array by each
/// row's position. Row groups take their positions' coefficient rows in a
/// local window once (a run of consecutive positions in one copy) and every
/// array of the group rotates over them in one pass.
unsafe fn rotate_rows(windows: &mut Windows, arrays: &[(*mut u16, usize)], table: *const u16,
    positions: *const i32, rows: usize, head_width: usize) {
    unsafe {
        let half = head_width / 2;
        let positions = staged_indices(windows, 2, positions, rows);
        if half * 2 != head_width || half * 8 > windows.bytes {
            for &(values, heads) in arrays {
                for row in 0..rows {
                    rotate(values.add(row * heads * head_width), table,
                        *positions.add(row) as usize, heads, head_width);
                }
            }
            return;
        }
        let coefficients = windows.get::<u16>(1);
        let group = windows.bytes / (half * 8);
        let mut row = 0;
        while row < rows {
            let count = core::cmp::min(group, rows - row);
            let mut index = 0;
            while index < count {
                let first = *positions.add(row + index);
                let mut run = 1;
                while index + run < count && *positions.add(row + index + run) == first + run as i32 {
                    run += 1;
                }
                core::ptr::copy_nonoverlapping(table.add(first as usize * half * 4),
                    coefficients.add(index * half * 4), run * half * 4);
                index += run;
            }
            for &(values, heads) in arrays {
                let at = values.add(row * heads * head_width);
                transform_rows(at, coefficients, at, half, heads, count);
            }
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

/// Products of the leading columns of BF16 rows with independent storage
/// strides, rounded to BF16.
///
/// # Safety
/// Input and weight row strides cover `columns` elements. Output covers
/// [rows, outputs] BF16 elements and occupies its own storage.
#[inline(never)]
pub unsafe fn matmul_strided_bf16(input: *const u16, weights: *const u16,
    output: *mut u16, rows: usize, outputs: usize, columns: usize,
    input_stride: usize, weight_stride: usize) {
    unsafe {
        for row in 0..rows {
            for channel in 0..outputs {
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    sum += bf16_read(weights, channel * weight_stride + column)
                        * bf16_read(input, row * input_stride + column);
                }
                bf16_write(output, row * outputs + channel, sum);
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

/// [`transform_pairs`] over `rows` consecutive rows of `groups` groups: row
/// `r` applies the coefficients `coefficients[r·pairs·4 ..]`.
///
/// # Safety
/// Input and output cover [rows, groups, 2, pairs]; coefficients cover
/// [rows, pairs, 2, 2]. Output equals input or occupies disjoint storage.
#[inline(never)]
pub unsafe fn transform_rows(input: *const u16, coefficients: *const u16, output: *mut u16,
    pairs: usize, groups: usize, rows: usize) {
    unsafe {
        let width = groups * 2 * pairs;
        for row in 0..rows {
            transform_pairs(input.add(row * width), coefficients.add(row * pairs * 4),
                output.add(row * width), pairs, groups);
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

/// Columns of one down-projection range in the multi-row mid stage: each
/// range's product rounds to BF16 before it joins the running sum. The
/// final stage and single-row steps take the whole inner dimension as one
/// range.
const DOWN_RANGE: usize = 1024;

/// BF16 down projection of `rows` activation rows into `sums`
/// `[rows, width]`. The inner dimension splits into column ranges of `range`
/// columns (one range for zero): each range's product rounds to BF16, and
/// later ranges add into the BF16 sums with BF16 rounding through
/// `rounded`.
///
/// # Safety
/// Activations cover [rows, intermediate], weights [width, intermediate];
/// `rounded` and `sums` hold [rows, width] BF16 values, each in its own
/// storage.
unsafe fn down_rows(activated: *const u16, weight: *const u16, rounded: *mut u16,
    sums: *mut u16, rows: usize, width: usize, intermediate: usize, range: usize) {
    unsafe {
        if range == 0 || range >= intermediate {
            matmul_bf16(activated, weight, sums, rows, width, intermediate);
            return;
        }
        let mut start = 0;
        while start < intermediate {
            let columns = core::cmp::min(range, intermediate - start);
            let target = if start == 0 { sums } else { rounded };
            matmul_strided_bf16(activated.add(start), weight.add(start), target, rows, width,
                columns, intermediate, intermediate);
            if start > 0 { add_bf16(sums, rounded, sums, rows * width); }
            start += columns;
        }
    }
}

/// Output projection, residual, RMSNorm and MLP with the reference rounding:
/// the BF16 output projection adds the hidden rows with BF16 rounding, the
/// post-attention RMSNorm feeds the BF16 up and FP32 gate products, the
/// BF16 SiLU product feeds the down projection ([`down_rows`] over ranges of
/// `down_range` columns, one range for zero), and its BF16 rows add the
/// residual with BF16 rounding. With a non-null `next_gamma`, the closing
/// residual sum also RMS-normalizes over `next` into `next_normalized` with
/// that gamma.
unsafe fn post_attention(windows: &mut Windows, weighted_v: *const u16, hidden: *const u16,
    o_weight: *const u16, post_norm: *const u16, up_weight: *const u16,
    gate_weight: *const u16, down_weight: *const u16, output: *mut u16,
    residual: *mut u16, normalized: *mut u16, activated: *mut u16,
    hidden_width: usize, intermediate: usize, query_width: usize, epsilon: f32,
    tokens: usize, decode: bool, down_range: usize, next: Site, next_gamma: *const u16,
    next_normalized: *mut u16) {
    unsafe {
        let projection = activated.add(tokens * intermediate).cast::<f32>();
        if tokens == 1 && decode && row_windows(windows, hidden_width) {
            post_attention_row(windows, weighted_v, hidden, o_weight, post_norm, up_weight,
                gate_weight, down_weight, output, activated, projection, hidden_width,
                intermediate, query_width, epsilon, next, next_gamma, next_normalized);
            return;
        }
        let elements = tokens * hidden_width;
        let attended = projection.cast::<u16>();
        matmul_bf16(weighted_v, o_weight, attended, tokens, hidden_width, query_width);
        residual_norm_rows(windows, attended, hidden, post_norm, residual, normalized,
            tokens, hidden_width, epsilon, partition(Site::Attention, decode));
        matmul_bf16(normalized, up_weight, activated,
            tokens, intermediate, hidden_width);
        matmul_f32(normalized, gate_weight, projection,
            tokens, intermediate, hidden_width);
        silu_mul_bf16(projection, activated, activated, tokens * intermediate);
        let rounded = projection.cast::<u16>();
        let down = rounded.add(elements);
        down_rows(activated, down_weight, rounded, down, tokens, hidden_width,
            intermediate, down_range);
        if next_gamma.is_null() {
            add_bf16(down, residual, output, elements);
        } else {
            residual_norm_rows(windows, down, residual, next_gamma, output,
                next_normalized, tokens, hidden_width, epsilon, partition(next, decode));
        }
    }
}

/// Whether a local window holds one BF16 row of `width`.
fn row_windows(windows: &Windows, width: usize) -> bool { width * 2 <= windows.bytes }

/// The BF16 SiLU product of one normalized row: `activated` takes
/// `bf16(bf16(silu(gate)) · bf16(up))` of the row's FP32 up and gate
/// products, which `projection` holds in that order. Gate rows that follow
/// the up rows in storage form one product of `2 · intermediate` channels.
unsafe fn up_gate_row(normalized: *const u16, up_weight: *const u16,
    gate_weight: *const u16, activated: *mut u16, projection: *mut f32, hidden_width: usize,
    intermediate: usize) {
    unsafe {
        if up_weight.wrapping_add(intermediate * hidden_width) == gate_weight {
            matmul_f32(normalized, up_weight, projection, 1, 2 * intermediate, hidden_width);
        } else {
            matmul_f32(normalized, up_weight, projection, 1, intermediate, hidden_width);
            matmul_f32(normalized, gate_weight, projection.add(intermediate), 1, intermediate,
                hidden_width);
        }
        silu_product_bf16(projection.add(intermediate), projection, activated, intermediate);
    }
}

/// [`post_attention`] of one decode row: the gamma rows, the residual sums
/// and the normalized rows stay in local windows 0, 1 and 2, so the
/// products read and write them there; the residual row of the closing sum
/// is the window's sum. A null `next_normalized` leaves the closing
/// normalized row in window 2.
unsafe fn post_attention_row(windows: &mut Windows, weighted_v: *const u16,
    hidden: *const u16, o_weight: *const u16, post_norm: *const u16, up_weight: *const u16,
    gate_weight: *const u16, down_weight: *const u16, output: *mut u16, activated: *mut u16,
    projection: *mut f32, hidden_width: usize, intermediate: usize, query_width: usize,
    epsilon: f32, next: Site, next_gamma: *const u16, next_normalized: *mut u16) {
    unsafe {
        let staged_gamma = windows.get::<u16>(0);
        let staged_sum = windows.get::<u16>(1);
        let staged_normalized = windows.get::<u16>(2);
        let (partials, mirrored) = partition(Site::Attention, true);
        matmul_bf16(weighted_v, o_weight, staged_normalized, 1, hidden_width, query_width);
        add_bf16(staged_normalized, hidden, staged_sum, hidden_width);
        core::ptr::copy_nonoverlapping(post_norm, staged_gamma, hidden_width);
        rms_norm_rows(staged_sum, staged_gamma, staged_normalized, 1, hidden_width, epsilon,
            partials, mirrored);
        up_gate_row(staged_normalized, up_weight, gate_weight, activated, projection,
            hidden_width, intermediate);
        matmul_bf16(activated, down_weight, staged_normalized, 1, hidden_width, intermediate);
        add_bf16(staged_normalized, staged_sum, staged_sum, hidden_width);
        core::ptr::copy_nonoverlapping(staged_sum, output, hidden_width);
        if !next_gamma.is_null() {
            let (partials, mirrored) = partition(next, true);
            core::ptr::copy_nonoverlapping(next_gamma, staged_gamma, hidden_width);
            rms_norm_rows(staged_sum, staged_gamma, staged_normalized, 1, hidden_width, epsilon,
                partials, mirrored);
            if !next_normalized.is_null() {
                core::ptr::copy_nonoverlapping(staged_normalized, next_normalized, hidden_width);
            }
        }
    }
}

/// Returns true when `width` bytes at `left` equal those at `right`.
unsafe fn same_bytes(left: *const u8, right: *const u8, width: usize) -> bool {
    unsafe {
        core::slice::from_raw_parts(left, width) == core::slice::from_raw_parts(right, width)
    }
}

/// The larger of `floor` and the smallest `end` whose rows `end - 1..rows`
/// of `(base, width)` all equal the final row: the scan reads rows from the
/// end down to row `floor - 1` at most. Rows that fit a local window compare
/// through local copies. Each group copy starts at a multiple of `unit`
/// rows, the fewest rows whose bytes fill whole 32-byte blocks, so every
/// copy starts 32-byte aligned past an aligned base; the first group
/// carries the final row, which the comparison window takes from local
/// memory.
unsafe fn trailing_group(windows: &mut Windows, base: *const u8, width: usize,
    rows: usize, floor: usize) -> usize {
    unsafe {
        let limit = floor.saturating_sub(1);
        let mut end = rows;
        let mut unit = 1;
        while unit < 32 && unit * width % 32 != 0 { unit *= 2; }
        if width == 0 || windows.bytes / width < unit {
            while end > core::cmp::max(floor, 1) && same_bytes(base.add((end - 2) * width),
                base.add((rows - 1) * width), width) {
                end -= 1;
            }
            return core::cmp::max(end, floor);
        }
        let last = windows.get::<u8>(0);
        let group = windows.get::<u8>(1);
        let span = windows.bytes / width - (unit - 1);
        let mut high = rows;
        while high > limit {
            let start = core::cmp::max(high.saturating_sub(span), limit);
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
            while row > core::cmp::max(low, limit) {
                row -= 1;
                if !same_bytes(group.add((row - low) * width), last, width) {
                    return core::cmp::max(end, floor);
                }
                end -= 1;
            }
            high = low;
        }
        core::cmp::max(end, floor)
    }
}

/// Rows to compute for a row-wise stage. Trailing rows whose bytes equal the
/// final row in every `(base, row_bytes)` input produce that row's outputs,
/// so the result covers the distinct prefix and the first of the trailing
/// group; [`replicate_rows`] supplies the remaining output rows. Each input
/// compares only past the rows the earlier ones keep, so callers list the
/// narrow inputs first.
unsafe fn leading_rows(windows: &mut Windows, inputs: &[(*const u8, usize)], rows: usize)
    -> usize {
    unsafe {
        if rows <= 1 { return rows; }
        let mut end = 1;
        let mut index = 0;
        while index < inputs.len() && end < rows {
            let (base, width) = inputs[index];
            end = trailing_group(windows, base, width, rows, end);
            index += 1;
        }
        end
    }
}

/// Fill rows `computed..rows` with a copy of row `computed - 1`.
unsafe fn replicate_rows(base: *mut u8, width: usize, computed: usize, rows: usize) {
    unsafe {
        if computed == 0 || computed >= rows { return; }
        fill_rows(base.add((computed - 1) * width), base.add(computed * width), width,
            rows - computed);
    }
}

/// Index of the entry of a `rows`-entry table of `key_bytes`-byte keys that
/// equals the leading `key_bytes` bytes of `operand`, or `rows` when none
/// does. A table and key that fit a local window compare through one local
/// copy of each.
unsafe fn keyed_row(windows: &Windows, keys: *const u8, rows: usize, key_bytes: usize,
    operand: *const u8) -> usize {
    unsafe {
        let (keys, operand) = if (rows + 1) * key_bytes <= windows.bytes {
            let staged = windows.get::<u8>(0);
            core::ptr::copy_nonoverlapping(keys, staged, rows * key_bytes);
            core::ptr::copy_nonoverlapping(operand, staged.add(rows * key_bytes), key_bytes);
            (staged as *const u8, staged.add(rows * key_bytes) as *const u8)
        } else { (keys, operand) };
        let mut row = 0;
        while row < rows && !same_bytes(keys.add(row * key_bytes), operand, key_bytes) {
            row += 1;
        }
        row
    }
}

/// Row `row` of a table of `width`-element rows, or null past its `rows` rows.
unsafe fn table_entry(table: *const u16, row: usize, rows: usize, width: usize) -> *const u16 {
    unsafe { if row < rows { table.add(row * width) } else { core::ptr::null() } }
}

/// Copy `count` rows of `row_bytes` bytes out of a slot-addressed table:
/// row `index` of `rows` takes table row `slots[index]`, and a negative slot
/// gives a zero row. Consecutive slots move as one run.
///
/// # Safety
/// The table covers every named slot; `rows` covers `count` rows apart from
/// the table.
#[inline(never)]
pub unsafe fn gather_table_rows(table: *const u8, slots: *const i32, rows: *mut u8,
    count: usize, row_bytes: usize) {
    unsafe {
        let mut index = 0;
        while index < count {
            let slot = *slots.add(index);
            if slot < 0 {
                core::ptr::write_bytes(rows.add(index * row_bytes), 0, row_bytes);
                index += 1;
                continue;
            }
            let mut run = 1;
            while index + run < count && *slots.add(index + run) == slot + run as i32 {
                run += 1;
            }
            core::ptr::copy_nonoverlapping(table.add(slot as usize * row_bytes),
                rows.add(index * row_bytes), run * row_bytes);
            index += run;
        }
    }
}

/// Copy `count` rows of `row_bytes` bytes into a slot-addressed table in
/// row order: table row `slots[index]` takes row `index` of `rows`, and a
/// negative slot writes nothing. Consecutive slots move as one run.
///
/// # Safety
/// The table covers every named slot; `rows` covers `count` rows apart from
/// the table.
#[inline(never)]
pub unsafe fn scatter_table_rows(rows: *const u8, slots: *const i32, table: *mut u8,
    count: usize, row_bytes: usize) {
    unsafe {
        let mut index = 0;
        while index < count {
            let slot = *slots.add(index);
            if slot < 0 {
                index += 1;
                continue;
            }
            let mut run = 1;
            while index + run < count && *slots.add(index + run) == slot + run as i32 {
                run += 1;
            }
            core::ptr::copy_nonoverlapping(rows.add(index * row_bytes),
                table.add(slot as usize * row_bytes), run * row_bytes);
            index += run;
        }
    }
}

/// [`post_attention`] of one decode row that returns its closing normalized
/// row, RMS-normalized over `next`: in local window 2 when the windows hold
/// a row, else in `normalized` through `residual` and the leaves alone.
unsafe fn post_attention_one(windows: &mut Windows, weighted_v: *const u16,
    hidden: *const u16, o_weight: *const u16, post_norm: *const u16, up_weight: *const u16,
    gate_weight: *const u16, down_weight: *const u16, output: *mut u16, residual: *mut u16,
    normalized: *mut u16, activated: *mut u16, hidden_width: usize, intermediate: usize,
    query_width: usize, epsilon: f32, next: Site, next_gamma: *const u16) -> *const u16 {
    unsafe {
        let projection = activated.add(intermediate).cast::<f32>();
        if row_windows(windows, hidden_width) {
            post_attention_row(windows, weighted_v, hidden, o_weight, post_norm, up_weight,
                gate_weight, down_weight, output, activated, projection, hidden_width,
                intermediate, query_width, epsilon, next, next_gamma, core::ptr::null_mut());
            return windows.get::<u16>(2);
        }
        let (partials, mirrored) = partition(Site::Attention, true);
        matmul_bf16(weighted_v, o_weight, normalized, 1, hidden_width, query_width);
        add_bf16(normalized, hidden, residual, hidden_width);
        rms_norm_rows(residual, post_norm, normalized, 1, hidden_width, epsilon, partials,
            mirrored);
        up_gate_row(normalized, up_weight, gate_weight, activated, projection, hidden_width,
            intermediate);
        matmul_bf16(activated, down_weight, normalized, 1, hidden_width, intermediate);
        add_bf16(normalized, residual, output, hidden_width);
        if !next_gamma.is_null() {
            let (partials, mirrored) = partition(next, true);
            rms_norm_rows(output, next_gamma, normalized, 1, hidden_width, epsilon, partials,
                mirrored);
        }
        normalized
    }
}

/// [`first_tokenwise`] of one token, over the same operand words.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
#[inline(never)]
pub fn first_tokenwise_row(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let hidden_width = word(words, 21) as usize;
        let query_heads = word(words, 22) as usize;
        let kv_heads = word(words, 23) as usize;
        let head_width = word(words, 24) as usize;
        let epsilon = f32::from_bits(word(words, 25) as u32);
        let id = *address::<i32>(words, 1) as usize;
        let row = address::<u16>(words, 0).add(id * hidden_width);
        let hidden = address::<u16>(words, 12);
        let normalized = if hidden_width * 2 <= windows.bytes {
            let staged = windows.get::<u16>(1);
            core::ptr::copy_nonoverlapping(row, staged, hidden_width);
            core::ptr::copy_nonoverlapping(staged, hidden, hidden_width);
            let local = windows.get::<u16>(2);
            let gamma = windows.get::<u16>(0);
            core::ptr::copy_nonoverlapping(address::<u16>(words, 10), gamma, hidden_width);
            let (partials, mirrored) = partition(Site::Input, true);
            rms_norm_rows(staged, gamma, local, 1, hidden_width, epsilon, partials, mirrored);
            local
        } else {
            core::ptr::copy_nonoverlapping(row, hidden, hidden_width);
            let normalized = address::<u16>(words, 16);
            let (partials, mirrored) = partition(Site::Input, true);
            rms_norm_rows(hidden, address(words, 10), normalized, 1, hidden_width, epsilon,
                partials, mirrored);
            normalized
        };
        project_and_scatter(&mut windows, normalized,
            [address(words, 2), address(words, 3), address(words, 4)],
            [address(words, 13), address(words, 14), address(words, 15)], address(words, 5),
            address(words, 6), address(words, 11), address(words, 18), address(words, 19),
            address(words, 17), address(words, 7), [address(words, 8), address(words, 9)],
            hidden_width, query_heads, kv_heads, head_width, word(words, 26) as usize);
    }
}

/// [`mid_tokenwise`] of one token, over the same operand words.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
#[inline(never)]
pub fn mid_tokenwise_row(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let hidden_width = word(words, 31) as usize;
        let intermediate = word(words, 32) as usize;
        let query_heads = word(words, 33) as usize;
        let kv_heads = word(words, 34) as usize;
        let head_width = word(words, 35) as usize;
        let epsilon = f32::from_bits(word(words, 36) as u32);
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let table_rows = word(words, 22) as usize;
        let layer = keyed_row(&windows, address(words, 21), table_rows, word(words, 23) as usize,
            address(words, 7));
        // Word 38: the bias tables' row stride; zero keeps each part's width.
        let joined_stride = word(words, 38) as usize;
        let query_stride = if joined_stride == 0 { query_width } else { joined_stride };
        let kv_stride = if joined_stride == 0 { kv_width } else { joined_stride };
        let normalized = post_attention_one(&mut windows, address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 5), address(words, 4),
            address(words, 6), address(words, 17), address(words, 24), address(words, 25),
            address(words, 26), hidden_width, intermediate, query_width, epsilon, Site::Next,
            address(words, 15));
        project_and_scatter(&mut windows, normalized,
            [address(words, 7), address(words, 8), address(words, 9)],
            [table_entry(address(words, 18), layer, table_rows, query_stride),
                table_entry(address(words, 19), layer, table_rows, kv_stride),
                table_entry(address(words, 20), layer, table_rows, kv_stride)],
            address(words, 10), address(words, 11), address(words, 16), address(words, 28),
            address(words, 29), address(words, 27), address(words, 12),
            [address(words, 13), address(words, 14)], hidden_width, query_heads, kv_heads,
            head_width, word(words, 37) as usize);
    }
}

/// [`last_tokenwise`] of one token, over the same operand words.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[inline(never)]
pub fn last_tokenwise_row(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let hidden_width = word(words, 15) as usize;
        let intermediate = word(words, 16) as usize;
        let query_width = word(words, 17) as usize;
        let vocabulary = word(words, 18) as usize;
        let epsilon = f32::from_bits(word(words, 19) as u32);
        let normalized = post_attention_one(&mut windows, address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 5), address(words, 4),
            address(words, 6), address(words, 10), address(words, 13), address(words, 11),
            address(words, 12), hidden_width, intermediate, query_width, epsilon, Site::Final,
            address(words, 7));
        matmul_bf16(normalized, address(words, 8), address(words, 9), 1, vocabulary,
            hidden_width);
    }
}

/// Embedding, input normalization, Q/K/V projections with biases, RoPE, and
/// cache writes of decoder layer 0.
///
/// Inputs 0..10 follow the loader's `first_tokenwise` operand order:
/// 0 embedding_table, 1 input_ids[T], 2 Q weight, 3 K weight, 4 V weight,
/// 5 rope_table, 6 position_ids[T], 7 kv_scatter_index[1, T], 8 k_cache,
/// 9 v_cache, 10 input_norm_weight. Outputs: 11 query_flat[T, Q],
/// 12 hidden_states[T, hidden]. Words 13..15: Q, K and V bias vectors.
/// Workspaces: 16 BF16 normalized[T, hidden], 17 FP32 projected[T, Q + 2·KV],
/// 18 BF16 key[T, KV], 19 BF16 value[T, KV].
/// Words 20..26: tokens, hidden, query heads, KV heads, head width,
/// epsilon bits, cache block size.
/// Caches hold [blocks, block size, KV heads, head width] rows; a scatter
/// entry names a token's flattened slot and a negative entry writes nothing.
/// Every row's Q, K, V and hidden values depend on its id and position only,
/// so trailing rows with the final row's id and position copy that row's.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn first_tokenwise(words: *const u64) {
    unsafe {
        if word(words, 20) == 1 {
            first_tokenwise_row(words);
            return;
        }
        first_tokenwise_rows(words);
    }
}

/// [`first_tokenwise`] of two or more tokens. Its windows live in its own
/// frame, a sibling of [`first_tokenwise_row`]'s frame, so the deepest call
/// chain holds one window set and the stage frame fits the PE's on-chip
/// task window.
#[inline(never)]
pub fn first_tokenwise_rows(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 20) as usize;
        let hidden_width = word(words, 21) as usize;
        let query_heads = word(words, 22) as usize;
        let kv_heads = word(words, 23) as usize;
        let head_width = word(words, 24) as usize;
        let kv_width = kv_heads * head_width;
        let embedding = address::<u16>(words, 0);
        let ids = address::<i32>(words, 1);
        let hidden = address::<u16>(words, 12);
        let rows = leading_rows(&mut windows, &[(ids.cast::<u8>(), 4),
            (address::<u8>(words, 6), 4)], tokens);
        let ids = staged_indices(&windows, 0, ids, rows);
        gather_table_rows(embedding.cast::<u8>(), ids, hidden.cast::<u8>(), rows,
            hidden_width * 2);
        let key = address::<u16>(words, 18);
        let value = address::<u16>(words, 19);
        pre_attention_separate(&mut windows, hidden, address(words, 10), address(words, 2),
            address(words, 13), address(words, 3), address(words, 14), address(words, 4),
            address(words, 15), address(words, 5), address(words, 6), address(words, 11),
            key, value, address(words, 16), address(words, 17),
            4 * tokens * (query_heads + 2 * kv_heads) * head_width,
            rows, hidden_width, query_heads, kv_heads, head_width,
            f32::from_bits(word(words, 25) as u32), partition(Site::Input, tokens == 1));
        replicate_rows(address(words, 11), query_heads * head_width * 2, rows, tokens);
        replicate_rows(hidden.cast::<u8>(), hidden_width * 2, rows, tokens);
        let scatter = address::<i32>(words, 7);
        scatter_computed_rows(&mut windows, key, value, scatter, scatter, address(words, 8),
            address(words, 9), rows, tokens, kv_width, word(words, 26) as usize);
    }
}

/// Output projection, residual, dense MLP, then the next layer's input
/// normalization, Q/K/V projections with biases, RoPE and cache writes.
///
/// Inputs 0..15 follow the loader's `mid_tokenwise` operand order:
/// 0 weighted_v[T, Q], 1 hidden_states[T, hidden], 2 O weight, 3 post
/// attention gamma, 4 gate weight, 5 up weight, 6 down weight, then the
/// next layer's 7 Q weight, 8 K weight, 9 V weight, 10 rope_table,
/// 11 position_ids, 12 kv_scatter_index[1, T], 13 k_cache, 14 v_cache,
/// 15 input gamma. Outputs: 16 query_flat[T, Q], 17 hidden_states_out.
/// Words 18..21: per-layer tables of Q, K and V bias rows and of Q weight
/// keys; 22 table rows; 23 key bytes. The next layer is the table row whose
/// key equals the leading bytes of the Q weight operand; without one, the
/// projections add no bias. Word 38 holds the elements between one layer's
/// bias rows and the next in the three bias tables, which may share one
/// table of joined rows; zero gives each table its own part's width.
/// Workspaces: 24 BF16 residual[T, hidden], 25 BF16 normalized[T, hidden],
/// 26 activated storage of 2·T·intermediate + 4·T·max(intermediate, hidden)
/// bytes and at least 10·intermediate (a one-row step's BF16 row, then its
/// joined FP32 up and gate rows), 27 FP32 projected[T, max(Q, KV)], 28 BF16 key[T, KV], 29 BF16 value.
/// Words 30..37: tokens, hidden, intermediate, query heads, KV heads, head
/// width, epsilon bits, cache block size; 38 bias row stride.
/// Every row depends on its weighted V, hidden and position rows, so
/// trailing rows equal to the final row in all three copy that row's values.
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn mid_tokenwise(words: *const u64) {
    unsafe {
        if word(words, 30) == 1 {
            mid_tokenwise_row(words);
            return;
        }
        mid_tokenwise_rows(words);
    }
}

/// [`mid_tokenwise`] of two or more tokens. Its windows live in its own
/// frame, a sibling of [`mid_tokenwise_row`]'s frame, so the deepest call
/// chain holds one window set and the stage frame fits the PE's on-chip
/// task window.
#[inline(never)]
pub fn mid_tokenwise_rows(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; TOKENWISE_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 3);
        let tokens = word(words, 30) as usize;
        let hidden_width = word(words, 31) as usize;
        let intermediate = word(words, 32) as usize;
        let query_heads = word(words, 33) as usize;
        let kv_heads = word(words, 34) as usize;
        let head_width = word(words, 35) as usize;
        let epsilon = f32::from_bits(word(words, 36) as u32);
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let table_rows = word(words, 22) as usize;
        let layer = keyed_row(&windows, address(words, 21), table_rows, word(words, 23) as usize,
            address(words, 7));
        // Word 38: the bias tables' row stride; zero keeps each part's width.
        let joined_stride = word(words, 38) as usize;
        let query_stride = if joined_stride == 0 { query_width } else { joined_stride };
        let kv_stride = if joined_stride == 0 { kv_width } else { joined_stride };
        let hidden = address::<u16>(words, 17);
        let rows = leading_rows(&mut windows, &[(address::<u8>(words, 11), 4),
            (address::<u8>(words, 1), hidden_width * 2), (address::<u8>(words, 0), query_width * 2)],
            tokens);
        let normalized = address::<u16>(words, 25);
        post_attention(&mut windows, address(words, 0), address(words, 1),
            address(words, 2), address(words, 3), address(words, 5),
            address(words, 4), address(words, 6), hidden, address(words, 24),
            normalized, address(words, 26), hidden_width, intermediate,
            query_width, epsilon, rows, tokens == 1, if tokens == 1 { 0 } else { DOWN_RANGE },
            Site::Next, address(words, 15), normalized);
        let key = address::<u16>(words, 28);
        let value = address::<u16>(words, 29);
        project_and_rotate(&mut windows, normalized, address(words, 7),
            table_entry(address(words, 18), layer, table_rows, query_stride), address(words, 8),
            table_entry(address(words, 19), layer, table_rows, kv_stride), address(words, 9),
            table_entry(address(words, 20), layer, table_rows, kv_stride), address(words, 10),
            address(words, 11), address(words, 16), key, value, address(words, 27),
            (address(words, 26), 2 * tokens * intermediate
                + 4 * tokens * core::cmp::max(intermediate, hidden_width)),
            rows, hidden_width, query_heads, kv_heads, head_width);
        replicate_rows(address(words, 16), query_width * 2, rows, tokens);
        replicate_rows(hidden.cast::<u8>(), hidden_width * 2, rows, tokens);
        let scatter = address::<i32>(words, 12);
        scatter_computed_rows(&mut windows, key, value, scatter, scatter, address(words, 13),
            address(words, 14), rows, tokens, kv_width, word(words, 37) as usize);
    }
}

/// Final output projection, residual, dense MLP, normalization, and vocabulary projection.
///
/// Inputs 0..8 follow the loader's `last_tokenwise_with_lm_head` operand
/// order: 0 weighted_v, 1 hidden_states, 2 O weight, 3 post attention
/// gamma, 4 gate weight, 5 up weight, 6 down weight, 7 final gamma,
/// 8 lm_head weight. Output: 9 logits[tokens, vocabulary] BF16.
/// BF16 workspace addresses: 10 hidden[tokens, hidden],
/// 11 normalized[tokens, hidden], 12 activated storage for BF16 up
/// [tokens, intermediate] followed by FP32 projection[tokens,max(intermediate,hidden)]
/// reused for FP32 gate SiLU, at least 10·intermediate bytes (a one-row
/// step's joined FP32 up and gate rows past the BF16 row), 13 residual[tokens, hidden].
/// Dimensions/scalars: 14 tokens, 15 hidden, 16 intermediate, 17 query_width,
/// 18 vocabulary, 19 epsilon f32 bits.
/// Every bucket rounds the down projection once over the whole inner
/// dimension, the reference final stage's arithmetic; RMSNorm partitions
/// follow [`partition`].
/// Bit-identical trailing input pairs share one computed output row. Copying
/// its BF16 bits retains signed zeros and the results of NaN and infinity operands.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn last_tokenwise(words: *const u64) {
    unsafe {
        if word(words, 14) == 1 {
            last_tokenwise_row(words);
            return;
        }
        last_tokenwise_rows(words);
    }
}

/// [`last_tokenwise`] with the multi-row arithmetic, for every row count.
/// Its windows live in its own frame, a sibling of [`last_tokenwise_row`]'s
/// frame, so the deepest call chain holds one window set and the stage
/// frame fits the PE's on-chip task window.
#[inline(never)]
pub fn last_tokenwise_rows(words: *const u64) {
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
            address(words, 2), address(words, 3), address(words, 5), address(words, 4),
            address(words, 6), hidden, address(words, 13), normalized,
            address(words, 12), hidden_width, intermediate, query_width, epsilon, computed_tokens,
            false, 0, Site::Final, address(words, 7), normalized);
        let logits = address::<u16>(words, 9);
        matmul_bf16(normalized, address(words, 8), logits,
            computed_tokens, vocabulary, hidden_width);
        replicate_rows(logits.cast::<u8>(), vocabulary * 2, computed_tokens, tokens);
    }
}

/// Grouped-query attention over a gathered physical KV cache.
///
/// Inputs 0..4 follow the loader's `full_attention` operand order:
/// 0 query[batch * query_size, query_heads * head_width],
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
/// Word 15 holds zero (the stage layouts keep it).
/// Gather entries store flattened physical cache slots in cache tensors of
/// shape [cache_blocks, cache_block_size, kv_heads, head_width]; a negative
/// entry leaves its position without a key.
/// A single sequence without a cached prefix runs [`sequence_attention`];
/// every other shape runs [`cached_attention`].
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn full_attention(words: *const u64) {
    unsafe {
        if word(words, 7) == 1 && word(words, 9) == 0 {
            sequence_attention(words);
        } else {
            cached_attention(words);
        }
    }
}

/// [`full_attention`] of one sequence without a cached prefix: the operand
/// words of `full_attention` with batch 1 and cache size 0.
/// A single sequence's output row depends on its query and mask rows and the
/// shared keys and values, so trailing rows equal to the final row in both
/// copy that row's output.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn sequence_attention(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; ATTENTION_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 2);
        let attention_size = word(words, 8) as usize;
        let query_size = attention_size;
        let query_heads = word(words, 10) as usize;
        let kv_heads = word(words, 11) as usize;
        let head_width = word(words, 12) as usize;
        let scale = f32::from_bits(word(words, 13) as u32);
        let query_bytes = query_heads * head_width * 2;
        let query = address::<u16>(words, 0);
        let gather = address::<i32>(words, 1);
        let mask = address::<u8>(words, 4);
        let output = address::<u16>(words, 5);
        let workspace = address::<u8>(words, 6);
        let rows = leading_rows(&mut windows, &[(mask, attention_size),
            (query.cast::<u8>(), query_bytes)], query_size);
        attention_separate(query, core::ptr::null(), core::ptr::null(), gather, gather,
            address(words, 2), address(words, 3), mask, output, workspace, 1, rows,
            attention_size, attention_size, query_heads, kv_heads, head_width, scale);
        replicate_rows(output.cast::<u8>(), query_bytes, rows, query_size);
    }
}

/// [`full_attention`] of query rows that follow a cached prefix: the
/// operand words of `full_attention`, with every position read through the
/// gather list.
/// Every output row depends on its query, mask and gather rows, so trailing
/// rows equal to the final row in all of them copy that row's output.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
pub fn cached_attention(words: *const u64) {
    unsafe {
        let mut storage = core::mem::MaybeUninit::<[u64; ATTENTION_WINDOWS]>::uninit();
        let mut windows = Windows::over(&mut storage, 2);
        let batch = word(words, 7) as usize;
        let attention_size = word(words, 8) as usize;
        let query_size = attention_size - word(words, 9) as usize;
        let query_heads = word(words, 10) as usize;
        let kv_heads = word(words, 11) as usize;
        let head_width = word(words, 12) as usize;
        let scale = f32::from_bits(word(words, 13) as u32);
        let query_bytes = query_heads * head_width * 2;
        let query = address::<u16>(words, 0);
        let gather = address::<i32>(words, 1);
        let mask = address::<u8>(words, 4);
        let output = address::<u16>(words, 5);
        let workspace = address::<u8>(words, 6);
        let rows = leading_rows(&mut windows, &[(mask, query_size * attention_size),
            (gather.cast::<u8>(), attention_size * 4), (query.cast::<u8>(), query_size * query_bytes)],
            batch);
        attention_separate(query, core::ptr::null(), core::ptr::null(), gather, gather,
            address(words, 2), address(words, 3), mask, output, workspace, rows, query_size,
            attention_size, attention_size, query_heads, kv_heads, head_width, scale);
        replicate_rows(output.cast::<u8>(), query_size * query_bytes, rows, batch);
    }
}

/// [`cached_attention`] of one batch row, over the same operand words: the
/// row's query, mask and gather list give its output directly.
///
/// # Safety
/// The caller supplies live addresses with storage for the documented shapes.
#[inline(never)]
pub fn cached_attention_row(words: *const u64) {
    unsafe {
        let attention_size = word(words, 8) as usize;
        let gather = address::<i32>(words, 1);
        attention_separate(address(words, 0), core::ptr::null(), core::ptr::null(), gather,
            gather, address(words, 2), address(words, 3), address(words, 4), address(words, 5),
            address(words, 6), 1, attention_size - word(words, 9) as usize, attention_size,
            attention_size, word(words, 10) as usize, word(words, 11) as usize,
            word(words, 12) as usize, f32::from_bits(word(words, 13) as u32));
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
    projected: *mut f32, projected_bytes: usize, tokens: usize, hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize, epsilon: f32,
    ranges: (usize, usize)) {
    unsafe {
        normalize_rows(windows, hidden, norm_weight, normalized, tokens, hidden_width, hidden_width,
            epsilon, ranges);
        project_and_rotate(windows, normalized, q_weight, q_bias, k_weight, k_bias, v_weight,
            v_bias, rope, positions, query, key, value, projected, (projected, projected_bytes),
            tokens, hidden_width, query_heads, kv_heads, head_width);
    }
}

/// Q/K/V projections with biases and RoPE of normalized rows. One row whose
/// three weights sit back to back in memory, Q·K·V or V·K·Q, takes one
/// product over them as one weight matrix, into `wide` when it holds the
/// FP32 row.
unsafe fn project_and_rotate(windows: &mut Windows, normalized: *const u16,
    q_weight: *const u16, q_bias: *const u16, k_weight: *const u16,
    k_bias: *const u16, v_weight: *const u16, v_bias: *const u16,
    rope: *const u16, positions: *const i32, query: *mut u16,
    key: *mut u16, value: *mut u16, projected: *mut f32, wide: (*mut f32, usize),
    tokens: usize, hidden_width: usize, query_heads: usize, kv_heads: usize, head_width: usize) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let joined = query_width + 2 * kv_width;
        let forward = k_weight == q_weight.add(query_width * hidden_width)
            && v_weight == k_weight.add(kv_width * hidden_width);
        let backward = k_weight == v_weight.add(kv_width * hidden_width)
            && q_weight == k_weight.add(kv_width * hidden_width);
        if tokens == 1 {
            if let Some(at) = project_row(windows, normalized, [q_weight, k_weight, v_weight],
                [q_bias, k_bias, v_bias], rope, positions, hidden_width, query_heads, kv_heads,
                head_width) {
                let results = windows.get::<u16>(2);
                core::ptr::copy_nonoverlapping(results.add(at[0]), query, query_width);
                core::ptr::copy_nonoverlapping(results.add(at[1]), key, kv_width);
                core::ptr::copy_nonoverlapping(results.add(at[2]), value, kv_width);
                return;
            }
        }
        // Column offsets of Q, K and V in the joined row.
        let (base, q_at, k_at, v_at) = if forward {
            (q_weight, 0, query_width, query_width + kv_width)
        } else {
            (v_weight, 2 * kv_width, kv_width, 0)
        };
        let joined_rows = tokens * joined;
        if tokens == 1 && joined * 4 <= wide.1 && (forward || backward) {
            let row = wide.0;
            matmul_f32(normalized, base, row, 1, joined, hidden_width);
            add_bias_rows(windows, row.add(q_at), q_bias, query, 1, query_width);
            add_bias_rows(windows, row.add(k_at), k_bias, key, 1, kv_width);
            add_bias_rows(windows, row.add(v_at), v_bias, value, 1, kv_width);
        } else if tokens > 1 && (forward || backward) && joined * 2 <= windows.bytes
            && joined_rows * 6 <= wide.1 {
            // Several rows: one product over the joined weights into FP32
            // rows, the joined bias row added to each, then the Q, K and V
            // columns of every row move to their outputs.
            let products = wide.0;
            let sums = products.add(joined_rows).cast::<u16>();
            matmul_f32(normalized, base, products, tokens, joined, hidden_width);
            let bias = windows.get::<u16>(0);
            stage_biases([q_bias, k_bias, v_bias], [q_at, k_at, v_at],
                [query_width, kv_width, kv_width], bias);
            repeat_row(bias, sums, joined, tokens);
            add_f32_bf16_to_bf16(products, sums, sums, joined_rows);
            // The K and Q columns lie side by side in the joined row: their
            // rows move together, take one rotation over all their heads,
            // and then leave for their outputs.
            let rotated_width = query_width + kv_width;
            let first = core::cmp::min(q_at, k_at);
            if joined_rows * 6 + tokens * rotated_width * 2 <= wide.1 {
                let rotated = sums.add(joined_rows);
                copy_rows(sums.add(first).cast::<u8>(), joined * 2, rotated.cast::<u8>(),
                    rotated_width * 2, rotated_width * 2, tokens);
                rotate_rows(windows, &[(rotated, query_heads + kv_heads)], rope, positions,
                    tokens, head_width);
                for (at, output, width) in [(q_at, query, query_width), (k_at, key, kv_width)] {
                    copy_rows(rotated.add(at - first).cast::<u8>(), rotated_width * 2,
                        output.cast::<u8>(), width * 2, width * 2, tokens);
                }
                copy_rows(sums.add(v_at).cast::<u8>(), joined * 2, value.cast::<u8>(),
                    kv_width * 2, kv_width * 2, tokens);
                return;
            }
            for (at, output, width) in [(q_at, query, query_width), (k_at, key, kv_width),
                (v_at, value, kv_width)] {
                copy_rows(sums.add(at).cast::<u8>(), joined * 2, output.cast::<u8>(), width * 2,
                    width * 2, tokens);
            }
        } else {
            project_with_bias(windows, normalized, q_weight, q_bias, query, projected,
                tokens, query_width, hidden_width);
            project_with_bias(windows, normalized, k_weight, k_bias, key, projected,
                tokens, kv_width, hidden_width);
            project_with_bias(windows, normalized, v_weight, v_bias, value, projected,
                tokens, kv_width, hidden_width);
        }
        rotate_rows(windows, &[(query, query_heads), (key, kv_heads)], rope, positions, tokens,
            head_width);
    }
}

/// The start of the joined bias row when the Q, K and V biases lie back to
/// back at their joined-row columns `at`, else null.
fn joined_biases(biases: [*const u16; 3], at: [usize; 3]) -> *const u16 {
    let [q, k, v] = biases;
    let [q_at, k_at, v_at] = at;
    let base = if q_at == 0 { q } else if k_at == 0 { k } else { v };
    if !q.is_null() && !k.is_null() && !v.is_null() && q == base.wrapping_add(q_at)
        && k == base.wrapping_add(k_at) && v == base.wrapping_add(v_at) { base }
    else { core::ptr::null() }
}

/// The Q, K and V bias rows at their joined-row columns `at` of `target`
/// (a null bias gives zeros): biases that lie back to back in that column
/// order take one copy.
unsafe fn stage_biases(biases: [*const u16; 3], at: [usize; 3], widths: [usize; 3],
    target: *mut u16) {
    unsafe {
        let [q, k, v] = biases;
        let [q_at, k_at, v_at] = at;
        let base = joined_biases(biases, at);
        if !base.is_null() {
            core::ptr::copy_nonoverlapping(base, target, widths[0] + widths[1] + widths[2]);
            return;
        }
        stage_bias(q, target.add(q_at), widths[0]);
        stage_bias(k, target.add(k_at), widths[1]);
        stage_bias(v, target.add(v_at), widths[2]);
    }
}

/// One bias row at `target`, or zeros for a null bias.
unsafe fn stage_bias(bias: *const u16, target: *mut u16, width: usize) {
    unsafe {
        if bias.is_null() {
            core::ptr::write_bytes(target, 0, width);
        } else {
            core::ptr::copy_nonoverlapping(bias, target, width);
        }
    }
}

/// Q/K/V projections of one normalized row, plus biases (a null bias adds
/// zero), rounded to BF16, with Q and K rotated by the row's position, into
/// local window 2 at the returned column offsets of Q, K and V. Weights back
/// to back in Q·K·V or V·K·Q order take one product over them; others take
/// three products in Q·K·V order. The FP32 products fill window 0, the
/// position's coefficients and biases outside one joined row window 1; a
/// joined bias row adds from its own place. Returns `None`, before
/// any write, when the row's parts exceed a window.
unsafe fn project_row(windows: &mut Windows, normalized: *const u16, weights: [*const u16; 3],
    biases: [*const u16; 3], rope: *const u16, positions: *const i32, hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize) -> Option<[usize; 3]> {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        let joined = query_width + 2 * kv_width;
        let half = head_width / 2;
        if joined * 4 > windows.bytes || half * 2 != head_width
            || ((joined + 127) & !127) * 2 + half * 8 > windows.bytes { return None; }
        let [q_weight, k_weight, v_weight] = weights;
        let forward = k_weight == q_weight.add(query_width * hidden_width)
            && v_weight == k_weight.add(kv_width * hidden_width);
        let backward = k_weight == v_weight.add(kv_width * hidden_width)
            && q_weight == k_weight.add(kv_width * hidden_width);
        let staged = windows.get::<f32>(0);
        let at = if backward { [2 * kv_width, kv_width, 0] }
            else { [0, query_width, query_width + kv_width] };
        if forward {
            matmul_f32(normalized, q_weight, staged, 1, joined, hidden_width);
        } else if backward {
            matmul_f32(normalized, v_weight, staged, 1, joined, hidden_width);
        } else {
            matmul_f32(normalized, q_weight, staged, 1, query_width, hidden_width);
            matmul_f32(normalized, k_weight, staged.add(at[1]), 1, kv_width, hidden_width);
            matmul_f32(normalized, v_weight, staged.add(at[2]), 1, kv_width, hidden_width);
        }
        let bias = windows.get::<u16>(1);
        let results = windows.get::<u16>(2);
        // A joined bias row enters the sum in place; other biases stage in
        // window 1.
        let mut row = joined_biases(biases, at);
        if row.is_null() {
            stage_biases(biases, at, [query_width, kv_width, kv_width], bias);
            row = bias;
        }
        add_f32_bf16_to_bf16(staged, row, results, joined);
        let coefficients = bias.add((joined + 127) & !127);
        let position = *positions as usize;
        core::ptr::copy_nonoverlapping(rope.add(position * half * 4), coefficients, half * 4);
        transform_rows(results.add(at[0]), coefficients, results.add(at[0]), half, query_heads, 1);
        transform_rows(results.add(at[1]), coefficients, results.add(at[1]), half, kv_heads, 1);
        Some(at)
    }
}

/// Q/K/V projections, biases, RoPE and cache writes of one normalized row:
/// Q lands in `query`, and the row's slot (`scatter[0]`; negative writes
/// nothing) takes K and V. Rows that the local windows hold pass through
/// [`project_row`], whose products read `normalized` (local window 2 or
/// any other row) before its results fill window 2; others go through
/// `projected` (FP32, the widest part), `key` and `value`.
unsafe fn project_and_scatter(windows: &mut Windows, normalized: *const u16,
    weights: [*const u16; 3], biases: [*const u16; 3], rope: *const u16,
    positions: *const i32, query: *mut u16, key: *mut u16, value: *mut u16,
    projected: *mut f32, scatter: *const i32, caches: [*mut u16; 2], hidden_width: usize,
    query_heads: usize, kv_heads: usize, head_width: usize, block_size: usize) {
    unsafe {
        let query_width = query_heads * head_width;
        let kv_width = kv_heads * head_width;
        if let Some(at) = project_row(windows, normalized, weights, biases, rope, positions,
            hidden_width, query_heads, kv_heads, head_width) {
            // The cache rows take K and V from the local window.
            let results = windows.get::<u16>(2);
            core::ptr::copy_nonoverlapping(results.add(at[0]), query, query_width);
            scatter_key_value(results.add(at[1]), results.add(at[2]), scatter, scatter,
                caches[0], caches[1], 1, kv_width, block_size);
            return;
        }
        let outputs = [query, key, value];
        let widths = [query_width, kv_width, kv_width];
        let mut part = 0;
        while part < 3 {
            matmul_f32(normalized, weights[part], projected, 1, widths[part], hidden_width);
            if biases[part].is_null() {
                core::ptr::write_bytes(outputs[part], 0, widths[part]);
            } else {
                core::ptr::copy_nonoverlapping(biases[part], outputs[part], widths[part]);
            }
            add_f32_bf16_to_bf16(projected, outputs[part], outputs[part], widths[part]);
            part += 1;
        }
        let position = *positions as usize;
        rotate(query, rope, position, query_heads, head_width);
        rotate(key, rope, position, kv_heads, head_width);
        scatter_key_value(key, value, scatter, scatter, caches[0], caches[1], 1, kv_width,
            block_size);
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

/// The Q, K and V weights of one layer's joined projection rows.
fn joined_projections(rows: *const u16, hidden_width: usize, query_width: usize,
    kv_width: usize) -> (*const u16, *const u16, *const u16) {
    let key = rows.wrapping_add(query_width * hidden_width);
    (rows, key, key.wrapping_add(kv_width * hidden_width))
}

/// Decoder input stage with separate query, key, value, and hidden outputs.
///
/// Inputs 0..8: embedding, ids, input gamma, Q·K·V weight rows (Q rows, then
/// K rows, then V rows, back to back), Q bias, words 5 and 6 unread, rotary
/// coefficients, positions. Outputs 9..12: Q, K, V, hidden.
/// Words 13/14 supply constant K/V bias tensors. Workspaces 15/16 contain
/// BF16 normalized[tokens,hidden] and 6*tokens*(Q+2*KV) projected bytes
/// (FP32 joined Q·K·V rows, then their BF16 sums).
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
        let (q_weight, k_weight, v_weight) = joined_projections(address(words, 3), hidden_width,
            query_heads * head_width, kv_heads * head_width);
        pre_attention_separate(&mut windows, hidden, address(words, 2), q_weight,
            address(words, 4), k_weight, address(words, 13),
            v_weight, address(words, 14), address(words, 7),
            address(words, 8), address(words, 9), address(words, 10),
            address(words, 11), address(words, 15), address(words, 16),
            6 * rows * (query_heads + 2 * kv_heads) * head_width,
            rows, hidden_width, query_heads, kv_heads, head_width,
            f32::from_bits(word(words, 22) as u32), partition(Site::Input, tokens == 1));
        replicate_outputs(words, 9, [query_heads * head_width * 2, kv_heads * head_width * 2,
            kv_heads * head_width * 2, hidden_width * 2], rows, tokens);
    }
}

/// Decoder middle stage with separate query, key, value, and hidden outputs.
///
/// Inputs 0..15: weighted V, O weight, hidden, post gamma, gate, up, down,
/// input gamma, Q·K·V weight rows (as in [`first_tokenwise_separate`]), Q
/// bias, word 10 unread, K bias, word 12 unread, V bias, rotary
/// coefficients, positions. Outputs 16..19: Q, K, V, hidden.
/// Workspaces 20..23: residual BF16[tokens,hidden], normalized with the same
/// shape, activated 2*tokens*intermediate + 4*tokens*max(intermediate,hidden)
/// bytes, projected 6*tokens*(Q+2*KV) bytes (FP32 joined Q·K·V rows, then
/// their BF16 sums).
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
            query_width, epsilon, rows, tokens == 1, if tokens == 1 { 0 } else { DOWN_RANGE },
            Site::Next, address(words, 7), normalized);
        let (q_weight, k_weight, v_weight) = joined_projections(address(words, 8), hidden_width,
            query_width, kv_heads * head_width);
        project_and_rotate(&mut windows, normalized, q_weight,
            address(words, 9), k_weight, address(words, 11),
            v_weight, address(words, 13), address(words, 14),
            address(words, 15), address(words, 16), address(words, 17),
            address(words, 18), address(words, 23),
            (address(words, 23), 6 * rows * (query_width + 2 * kv_heads * head_width)),
            rows, hidden_width, query_heads, kv_heads, head_width);
        replicate_outputs(words, 16, [query_width * 2, kv_heads * head_width * 2,
            kv_heads * head_width * 2, hidden_width * 2], rows, tokens);
    }
}

/// Final decoder stage with weighted V, O weight, hidden, post gamma,
/// gate, up, down, final gamma, and vocabulary weights in words 0..8.
/// Output 9, workspaces 10..13, and dimensions 14..19 follow last_tokenwise.
/// Word 20 at 0 takes the multi-row arithmetic for every row count, so a
/// step of several tokens passes its last token's row alone; at 1 a one-row
/// step takes the single-row arithmetic of [`last_tokenwise_row`].
///
/// # Safety
/// The caller supplies the documented extents and separate output storage.
pub fn last_tokenwise_separate(words: *const u64) {
    unsafe {
        let mut args = [0_u64; 20];
        for index in 0..20 { args[index] = word(words, index); }
        args[1] = word(words, 2);
        args[2] = word(words, 1);
        if word(words, 20) == 0 {
            last_tokenwise_rows(args.as_ptr());
        } else {
            last_tokenwise(args.as_ptr());
        }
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

/// Write rows to their cache slots in token order. A flattened slot of a
/// `[blocks, block_size]` cache addresses row `slot`.
unsafe fn scatter_runs(rows: *const u16, scatter: *const i32, cache: *mut u16,
    tokens: usize, kv_width: usize, _block_size: usize) {
    unsafe {
        scatter_table_rows(rows.cast::<u8>(), scatter, cache.cast::<u8>(), tokens, kv_width * 2);
    }
}

/// Cache writes of `tokens` rows whose K and V rows from `computed` on
/// repeat row `computed - 1`: trailing tokens whose slots equal the final
/// token's repeat its write, which leaves the cache exactly as the full
/// sequence of writes does, so the comparison reads the slots alone. The
/// K and V rows past `computed` that the writes reach take copies of row
/// `computed - 1` first.
unsafe fn scatter_computed_rows(windows: &mut Windows, key: *mut u16, value: *mut u16,
    k_scatter: *const i32, v_scatter: *const i32, k_cache: *mut u16, v_cache: *mut u16,
    computed: usize, tokens: usize, kv_width: usize, block_size: usize) {
    unsafe {
        let rows = core::cmp::max(computed, leading_rows(windows,
            &[(k_scatter.cast::<u8>(), 4), (v_scatter.cast::<u8>(), 4)], tokens));
        replicate_rows(key.cast::<u8>(), kv_width * 2, computed, rows);
        replicate_rows(value.cast::<u8>(), kv_width * 2, computed, rows);
        let k_scatter = staged_indices(windows, 0, k_scatter, rows);
        let v_scatter = staged_indices(windows, 1, v_scatter, rows);
        scatter_key_value(key, value, k_scatter, v_scatter, k_cache, v_cache, rows,
            kv_width, block_size);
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

/// Prefill attention of one sequence as dense matrix products: FP32 scores of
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
