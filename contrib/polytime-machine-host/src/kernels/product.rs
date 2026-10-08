//! Matrix products in the reference's order: every output element is one
//! binary32 sum that starts at zero and adds `b · a` once per depth step in
//! ascending depth, each product rounded once and each sum rounded once.
//!
//! The lanes of a register hold sixteen output columns, so each lane is one
//! independent sum and the order of each sum is the order of the
//! definition; no product is fused into its sum. B is read in its own
//! encoding: a column-major B (depth contiguous, the output-major weight of
//! a linear layer) is transposed sixteen columns at a time in registers, a
//! row-major B (columns contiguous) is read sixteen columns per load, and
//! any other stride is read element by element. Up to eight rows of A share
//! one pass over B ([`product`]); more rows pack B into a panel of binary32
//! columns that every block of six rows reads from cache ([`packed`]).

#[cfg(target_arch = "x86_64")]
use ::wasm_direct_core::math::kernel::code;
use std::{prelude::rust_2024::*, thread_local};

pub(crate) use crate::consts::kernels::product::BLOCK_ROWS;
#[cfg(target_arch = "x86_64")]
use crate::consts::kernels::product::{AHEAD, PANEL_DEPTH, STAGE};
use crate::kernels::element::{get32, size};

/// The B operand of one product: element `(depth, column)` stands at
/// `base + (depth · depth_stride + column · column_stride) · size`.
#[derive(Clone, Copy)]
pub(crate) struct Side {
    pub base: *const u8,
    pub code: u64,
    pub depth_stride: isize,
    pub column_stride: isize,
}

// SAFETY: the side names memory the row lends for its whole call.
unsafe impl Send for Side {}
// SAFETY: as above.
unsafe impl Sync for Side {}

/// How a road walks B.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum Layout {
    /// Depth contiguous: sixteen columns transposed per tile.
    Columns,
    /// Columns contiguous: sixteen columns per load.
    Rows,
    /// Any other stride.
    General,
}

impl Side {
    #[cfg(target_arch = "x86_64")]
    fn layout(&self) -> Layout {
        if self.column_stride == 1 {
            Layout::Rows
        } else if self.depth_stride == 1 {
            Layout::Columns
        } else {
            Layout::General
        }
    }

    #[inline(always)]
    unsafe fn at(&self, depth: usize, column: usize) -> *const u8 {
        let offset = depth as isize * self.depth_stride
            + column as isize * self.column_stride;
        unsafe { self.base.offset(offset * size(self.code) as isize) }
    }
}

#[cfg(target_arch = "x86_64")]
thread_local! {
    /// The staged road's buffer: sixteen columns of [`STAGE`] depth steps.
    static STAGED: ::std::cell::RefCell<Vec<u16>> = const { ::std::cell::RefCell::new(Vec::new()) };
}

/// Writes the raw sums of `rows.len() <= 8` rows of A against columns
/// `first..last` of B into `out[row · stride + column - first]`.
///
/// # Safety
///
/// Every row of A holds `depth` binary32 values; B holds every element the
/// side names for the depth and columns; `out` holds the rows written,
/// each padded to a whole multiple of sixteen columns.
pub(crate) unsafe fn product(
    rows: &[*const f32],
    b: &Side,
    depth: usize,
    first: usize,
    last: usize,
    out: *mut f32,
    stride: usize,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe { roads::product(rows, b, depth, first, last, out, stride) };
        return;
    }
    unsafe { portable(rows, b, depth, first, last, out, stride) };
}

/// Writes the raw sums of any number of rows of A against columns
/// `first..last` of B, through panels of B packed as binary32 columns.
///
/// # Safety
///
/// As [`product`], with `panel` scratch the call may grow.
pub(crate) unsafe fn packed(
    rows: &[*const f32],
    b: &Side,
    depth: usize,
    first: usize,
    last: usize,
    out: *mut f32,
    stride: usize,
    panel: &mut Vec<f32>,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() {
        unsafe {
            roads::packed(rows, b, depth, first, last, out, stride, panel)
        };
        return;
    }
    let _ = panel;
    for start in (0..rows.len()).step_by(8) {
        let end = (start + 8).min(rows.len());
        unsafe {
            portable(
                &rows[start..end],
                b,
                depth,
                first,
                last,
                out.add(start * stride),
                stride,
            )
        };
    }
}

/// The road for hosts with no vector road: sixteen independent sums per
/// column block, in the same order.
unsafe fn portable(
    rows: &[*const f32],
    b: &Side,
    depth: usize,
    first: usize,
    last: usize,
    out: *mut f32,
    stride: usize,
) {
    let mut column = first;
    while column < last {
        let width = 16.min(last - column);
        for (row, a) in rows.iter().enumerate() {
            let mut sums = [0.0_f32; 16];
            for step in 0..depth {
                let input = unsafe { *a.add(step) };
                for (lane, sum) in sums.iter_mut().enumerate().take(width) {
                    let weight =
                        unsafe { get32(b.code, b.at(step, column + lane), 0) };
                    *sum += weight * input;
                }
            }
            for (lane, sum) in sums.iter().enumerate().take(width) {
                unsafe {
                    *out.add(row * stride + column - first + lane) = *sum
                };
            }
        }
        column += width;
    }
}

#[cfg(target_arch = "x86_64")]
mod roads {
    use ::core::arch::x86_64::*;

    use super::{AHEAD, Layout, PANEL_DEPTH, STAGE, STAGED, Side, Vec, code};
    use crate::kernels::x86::{gather, lanes, load, transpose, widen_half};

    /// One depth step of every row: `sums[row] += column · a[row][step]`.
    macro_rules! accumulate {
        ($sums:ident, $a:ident, $value:expr, $step:expr) => {{
            let value = $value;
            for row in 0..R {
                $sums[row] = _mm512_add_ps(
                    $sums[row],
                    _mm512_mul_ps(value, _mm512_set1_ps(*$a[row].add($step))),
                );
            }
        }};
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    pub(super) unsafe fn product(
        rows: &[*const f32],
        b: &Side,
        depth: usize,
        first: usize,
        last: usize,
        out: *mut f32,
        stride: usize,
    ) {
        match rows.len() {
            0 => {}
            1 => by_rows::<1>(rows, b, depth, first, last, out, stride),
            2 => by_rows::<2>(rows, b, depth, first, last, out, stride),
            3 => by_rows::<3>(rows, b, depth, first, last, out, stride),
            4 => by_rows::<4>(rows, b, depth, first, last, out, stride),
            5 => by_rows::<5>(rows, b, depth, first, last, out, stride),
            6 => by_rows::<6>(rows, b, depth, first, last, out, stride),
            7 => by_rows::<7>(rows, b, depth, first, last, out, stride),
            _ => by_rows::<8>(&rows[..8], b, depth, first, last, out, stride),
        }
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn by_rows<const R: usize>(
        rows: &[*const f32],
        b: &Side,
        depth: usize,
        first: usize,
        last: usize,
        out: *mut f32,
        stride: usize,
    ) {
        let mut a = [::core::ptr::null::<f32>(); R];
        a.copy_from_slice(&rows[..R]);
        let layout = b.layout();
        let mut column = first;
        while column < last {
            let width = 16.min(last - column);
            let sums = match (layout, b.code) {
                (Layout::Columns, code::BF16) => {
                    columns_staged::<R>(&a, b, depth, column, width)
                }
                (Layout::Columns, code::F32) => {
                    columns_word::<R, false>(&a, b, depth, column, width)
                }
                (Layout::Columns, _) => {
                    columns_word::<R, true>(&a, b, depth, column, width)
                }
                (Layout::Rows, _) => rows_of::<R>(&a, b, depth, column, width),
                (Layout::General, _) => {
                    general::<R>(&a, b, depth, column, width)
                }
            };
            for (row, sum) in sums.iter().enumerate() {
                _mm512_mask_storeu_ps(
                    out.add(row * stride + column - first),
                    lanes(width),
                    *sum,
                );
            }
            column += width;
        }
    }

    /// Sixteen bfloat16 columns, depth contiguous, read block by block: each
    /// column's next [`STAGE`] depth steps are copied whole into a buffer
    /// that stays in cache, so memory streams one long run per column at a
    /// time, and the transposing road reads the buffer.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn columns_staged<const R: usize>(
        a: &[*const f32; R],
        b: &Side,
        depth: usize,
        column: usize,
        width: usize,
    ) -> [__m512; R] {
        STAGED.with(|staged| {
            let mut staged = staged.borrow_mut();
            if staged.len() < 16 * STAGE {
                staged.resize(16 * STAGE, 0);
            }
            let buffer = staged.as_mut_ptr();
            let mut sums = [_mm512_setzero_ps(); R];
            let mut block = 0;
            while block < depth {
                let count = STAGE.min(depth - block);
                // Columns that follow each other in memory are one run, read
                // front to back in one copy.
                let stride =
                    if count == depth && b.column_stride == depth as isize {
                        ::core::ptr::copy_nonoverlapping(
                            b.at(0, column).cast::<u16>(),
                            buffer,
                            width * depth,
                        );
                        depth
                    } else {
                        for lane in 0..width {
                            ::core::ptr::copy_nonoverlapping(
                                b.at(block, column + lane).cast::<u16>(),
                                buffer.add(lane * STAGE),
                                count,
                            );
                        }
                        STAGE
                    };
                let side = Side {
                    base: buffer.cast_const().cast(),
                    code: code::BF16,
                    depth_stride: 1,
                    column_stride: stride as isize,
                };
                let mut shifted = [::core::ptr::null::<f32>(); R];
                for (row, held) in shifted.iter_mut().enumerate() {
                    *held = a[row].add(block);
                }
                sums =
                    columns_brain::<R>(sums, &shifted, &side, count, 0, width);
                block += count;
            }
            sums
        })
    }

    /// Sixteen bfloat16 columns, depth contiguous: thirty-two depth steps of
    /// sixteen columns load as sixteen rows of sixteen words, one transpose
    /// leaves word `j` of every column in register `j`, and its low and high
    /// halves are depth steps `2j` and `2j + 1`. Each column's line
    /// [`AHEAD`] bytes further on is asked for one tile early.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn columns_brain<const R: usize>(
        mut sums: [__m512; R],
        a: &[*const f32; R],
        b: &Side,
        depth: usize,
        column: usize,
        width: usize,
    ) -> [__m512; R] {
        let mut starts = [::core::ptr::null::<u8>(); 16];
        for (lane, start) in starts.iter_mut().enumerate().take(width) {
            *start = b.at(0, column + lane);
        }
        let high = _mm512_set1_epi32(0xffff_0000_u32 as i32);
        let reach = depth * 2;
        let mut step = 0;
        while step < depth {
            let count = 32.min(depth - step);
            let mask = if count == 32 {
                u32::MAX
            } else {
                (1_u32 << count) - 1
            };
            let mut tile = [_mm512_setzero_si512(); 16];
            let ahead = step * 2 + AHEAD;
            for lane in 0..width {
                if ahead < reach {
                    _mm_prefetch::<_MM_HINT_T0>(starts[lane].add(ahead).cast());
                }
                tile[lane] = _mm512_maskz_loadu_epi16(
                    mask,
                    starts[lane].add(step * 2).cast(),
                );
            }
            transpose(&mut tile);
            if count == 32 {
                for (pair, &transposed) in tile.iter().enumerate() {
                    accumulate!(
                        sums,
                        a,
                        _mm512_castsi512_ps(_mm512_slli_epi32::<16>(
                            transposed
                        )),
                        step + 2 * pair
                    );
                    accumulate!(
                        sums,
                        a,
                        _mm512_castsi512_ps(_mm512_and_si512(transposed, high)),
                        step + 2 * pair + 1
                    );
                }
            } else {
                for (pair, &transposed) in
                    tile.iter().enumerate().take(count.div_ceil(2))
                {
                    accumulate!(
                        sums,
                        a,
                        _mm512_castsi512_ps(_mm512_slli_epi32::<16>(
                            transposed
                        )),
                        step + 2 * pair
                    );
                    if 2 * pair + 1 < count {
                        accumulate!(
                            sums,
                            a,
                            _mm512_castsi512_ps(_mm512_and_si512(
                                transposed, high
                            )),
                            step + 2 * pair + 1
                        );
                    }
                }
            }
            step += count;
        }
        sums
    }

    /// Sixteen binary32 or binary16 columns, depth contiguous: sixteen depth
    /// steps of sixteen columns, widened per column, then transposed.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn columns_word<const R: usize, const HALF: bool>(
        a: &[*const f32; R],
        b: &Side,
        depth: usize,
        column: usize,
        width: usize,
    ) -> [__m512; R] {
        let mut sums = [_mm512_setzero_ps(); R];
        let mut starts = [::core::ptr::null::<u8>(); 16];
        for (lane, start) in starts.iter_mut().enumerate().take(width) {
            *start = b.at(0, column + lane);
        }
        let mut step = 0;
        while step < depth {
            let count = 16.min(depth - step);
            let mask = lanes(count);
            let mut tile = [_mm512_setzero_si512(); 16];
            for lane in 0..width {
                tile[lane] = if HALF {
                    _mm512_castps_si512(widen_half(_mm256_maskz_loadu_epi16(
                        mask,
                        starts[lane].add(step * 2).cast(),
                    )))
                } else {
                    _mm512_maskz_loadu_epi32(
                        mask,
                        starts[lane].add(step * 4).cast(),
                    )
                };
            }
            transpose(&mut tile);
            if count == 16 {
                for (word, &transposed) in tile.iter().enumerate() {
                    accumulate!(
                        sums,
                        a,
                        _mm512_castsi512_ps(transposed),
                        step + word
                    );
                }
            } else {
                for (word, &transposed) in tile.iter().enumerate().take(count) {
                    accumulate!(
                        sums,
                        a,
                        _mm512_castsi512_ps(transposed),
                        step + word
                    );
                }
            }
            step += count;
        }
        sums
    }

    /// Sixteen columns, columns contiguous: one load per depth step.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn rows_of<const R: usize>(
        a: &[*const f32; R],
        b: &Side,
        depth: usize,
        column: usize,
        width: usize,
    ) -> [__m512; R] {
        let mut sums = [_mm512_setzero_ps(); R];
        let mask = lanes(width);
        let start = b.at(0, column);
        let step_bytes =
            b.depth_stride * crate::kernels::element::size(b.code) as isize;
        macro_rules! walk {
            ($at:ident => $read:expr) => {
                for step in 0..depth {
                    let $at = start.offset(step as isize * step_bytes);
                    accumulate!(sums, a, $read, step);
                }
            };
        }
        match b.code {
            code::F32 => walk!(at => _mm512_maskz_loadu_ps(mask, at.cast())),
            code::BF16 => {
                walk!(at => crate::kernels::x86::widen_brain(_mm256_maskz_loadu_epi16(mask, at.cast())))
            }
            _ => {
                walk!(at => widen_half(_mm256_maskz_loadu_epi16(mask, at.cast())))
            }
        }
        sums
    }

    /// Sixteen columns at any stride: one element at a time.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn general<const R: usize>(
        a: &[*const f32; R],
        b: &Side,
        depth: usize,
        column: usize,
        width: usize,
    ) -> [__m512; R] {
        let mut sums = [_mm512_setzero_ps(); R];
        for step in 0..depth {
            let offset = step as isize * b.depth_stride
                + column as isize * b.column_stride;
            accumulate!(
                sums,
                a,
                gather(b.code, b.base, offset, b.column_stride, width),
                step
            );
        }
        sums
    }

    /// Fills `panel[group][step][lane]` with B's depth steps
    /// `start..start + count` of columns `first + 16 group + lane`, zero past
    /// `last`.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn pack(
        b: &Side,
        start: usize,
        count: usize,
        first: usize,
        last: usize,
        panel: *mut f32,
    ) {
        let groups = (last - first).div_ceil(16);
        let layout = b.layout();
        for group in 0..groups {
            let column = first + 16 * group;
            let width = 16.min(last - column);
            let into = panel.add(group * PANEL_DEPTH * 16);
            match layout {
                Layout::Columns => {
                    let brain = b.code == code::BF16;
                    let chunk = if brain { 32 } else { 16 };
                    let mut step = 0;
                    while step < count {
                        let held = chunk.min(count - step);
                        let mut tile = [_mm512_setzero_si512(); 16];
                        for (lane, loaded) in
                            tile.iter_mut().enumerate().take(width)
                        {
                            let at = b.at(start + step, column + lane);
                            *loaded = match b.code {
                                code::BF16 => {
                                    let mask = if held == 32 {
                                        u32::MAX
                                    } else {
                                        (1_u32 << held) - 1
                                    };
                                    _mm512_maskz_loadu_epi16(mask, at.cast())
                                }
                                code::F32 => _mm512_maskz_loadu_epi32(
                                    lanes(held),
                                    at.cast(),
                                ),
                                _ => _mm512_castps_si512(widen_half(
                                    _mm256_maskz_loadu_epi16(
                                        lanes(held),
                                        at.cast(),
                                    ),
                                )),
                            };
                        }
                        transpose(&mut tile);
                        if brain {
                            let high =
                                _mm512_set1_epi32(0xffff_0000_u32 as i32);
                            for (pair, &transposed) in
                                tile.iter().enumerate().take(held.div_ceil(2))
                            {
                                _mm512_storeu_ps(
                                    into.add((step + 2 * pair) * 16),
                                    _mm512_castsi512_ps(
                                        _mm512_slli_epi32::<16>(transposed),
                                    ),
                                );
                                if 2 * pair + 1 < held {
                                    _mm512_storeu_ps(
                                        into.add((step + 2 * pair + 1) * 16),
                                        _mm512_castsi512_ps(_mm512_and_si512(
                                            transposed, high,
                                        )),
                                    );
                                }
                            }
                        } else {
                            for (word, &transposed) in
                                tile.iter().enumerate().take(held)
                            {
                                _mm512_storeu_ps(
                                    into.add((step + word) * 16),
                                    _mm512_castsi512_ps(transposed),
                                );
                            }
                        }
                        step += held;
                    }
                }
                Layout::Rows => {
                    for step in 0..count {
                        _mm512_storeu_ps(
                            into.add(step * 16),
                            load(
                                b.code,
                                b.at(start + step, column),
                                lanes(width),
                            ),
                        );
                    }
                }
                Layout::General => {
                    for step in 0..count {
                        let offset = (start + step) as isize * b.depth_stride
                            + column as isize * b.column_stride;
                        _mm512_storeu_ps(
                            into.add(step * 16),
                            gather(
                                b.code,
                                b.base,
                                offset,
                                b.column_stride,
                                width,
                            ),
                        );
                    }
                }
            }
        }
    }

    /// `R` rows against `G` packed column groups over one panel, the sums
    /// carried in `out` between panels.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn micro<const R: usize, const G: usize>(
        rows: &[*const f32],
        start: usize,
        count: usize,
        panel: *const f32,
        out: *mut f32,
        stride: usize,
        fresh: bool,
    ) {
        let mut a = [::core::ptr::null::<f32>(); R];
        for (row, held) in a.iter_mut().enumerate() {
            *held = rows[row].add(start);
        }
        let mut sums = [[_mm512_setzero_ps(); G]; R];
        if !fresh {
            for (row, line) in sums.iter_mut().enumerate() {
                for (group, sum) in line.iter_mut().enumerate() {
                    *sum = _mm512_loadu_ps(out.add(row * stride + group * 16));
                }
            }
        }
        for step in 0..count {
            let mut columns = [_mm512_setzero_ps(); G];
            for (group, held) in columns.iter_mut().enumerate() {
                *held = _mm512_loadu_ps(
                    panel.add(group * PANEL_DEPTH * 16 + step * 16),
                );
            }
            for row in 0..R {
                let input = _mm512_set1_ps(*a[row].add(step));
                for group in 0..G {
                    sums[row][group] = _mm512_add_ps(
                        sums[row][group],
                        _mm512_mul_ps(columns[group], input),
                    );
                }
            }
        }
        for (row, line) in sums.iter().enumerate() {
            for (group, &sum) in line.iter().enumerate() {
                _mm512_storeu_ps(out.add(row * stride + group * 16), sum);
            }
        }
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    pub(super) unsafe fn packed(
        rows: &[*const f32],
        b: &Side,
        depth: usize,
        first: usize,
        last: usize,
        out: *mut f32,
        stride: usize,
        panel: &mut Vec<f32>,
    ) {
        let groups = (last - first).div_ceil(16);
        if panel.len() < groups * PANEL_DEPTH * 16 {
            panel.resize(groups * PANEL_DEPTH * 16, 0.0);
        }
        let panel = panel.as_mut_ptr();
        if depth == 0 {
            for row in 0..rows.len() {
                for column in 0..groups * 16 {
                    *out.add(row * stride + column) = 0.0;
                }
            }
            return;
        }
        let mut start = 0;
        while start < depth {
            let count = PANEL_DEPTH.min(depth - start);
            pack(b, start, count, first, last, panel);
            let mut row = 0;
            while row < rows.len() {
                let held = 6.min(rows.len() - row);
                let mut group = 0;
                while group < groups {
                    let pair = group + 1 < groups;
                    let out = out.add(row * stride + group * 16);
                    let panel =
                        panel.add(group * PANEL_DEPTH * 16).cast_const();
                    let rows = &rows[row..row + held];
                    let fresh = start == 0;
                    macro_rules! go {
                        ($r:literal) => {
                            if pair {
                                micro::<$r, 2>(
                                    rows, start, count, panel, out, stride,
                                    fresh,
                                )
                            } else {
                                micro::<$r, 1>(
                                    rows, start, count, panel, out, stride,
                                    fresh,
                                )
                            }
                        };
                    }
                    match held {
                        1 => go!(1),
                        2 => go!(2),
                        3 => go!(3),
                        4 => go!(4),
                        5 => go!(5),
                        _ => go!(6),
                    }
                    group += if pair { 2 } else { 1 };
                }
                row += held;
            }
            start += count;
        }
    }
}
