//! `Gemm`: `Y = α·(A·B) + β·Y + bias` over batched, broadcast matrices.
//!
//! The output splits into blocks of rows and chunks of columns per batch,
//! each block one task on the worker threads; a task forms its raw sums with
//! [`crate::kernels::product`] and then applies α, β and the bias to each sum
//! in the reference's order, rounding after each operation, and narrows once
//! into Y's encoding.

use ::std::cell::RefCell;
use std::{prelude::rust_2024::*, thread_local, vec};

use ::wasm_direct_core::math::kernel::{
    OPERANDS, RANK, code, decode_operand, role, status,
};

use crate::kernels::element::{get_integer, get32, put32, set_integer, size};
use crate::kernels::pool;
use crate::kernels::product::{BLOCK_ROWS, Side, packed, product};
use crate::kernels::view::{Operands, View};

thread_local! {
    /// One task's raw sums and packed panel.
    pub(crate) static SCRATCH: RefCell<(Vec<f32>, Vec<f32>)> = const { RefCell::new((Vec::new(), Vec::new())) };
}

/// One operand's place in every batch, and its row and column strides.
#[derive(Copy, Clone)]
struct Place {
    view: View,
    batch: [isize; RANK],
    row: isize,
    column: isize,
}

impl Place {
    fn new(view: View, rank: usize) -> Self {
        let mut batch = [0_isize; RANK];
        for (axis, stride) in batch.iter_mut().enumerate().take(rank - 2) {
            *stride = view.reach(axis);
        }
        Self {
            view,
            batch,
            row: view.reach(rank - 2),
            column: view.reach(rank - 1),
        }
    }

    /// The element offset of `(row, column)` of batch `index`.
    #[inline(always)]
    fn offset(&self, index: &[usize], row: usize, column: usize) -> isize {
        let mut offset =
            row as isize * self.row + column as isize * self.column;
        for (axis, at) in index.iter().enumerate() {
            offset += *at as isize * self.batch[axis];
        }
        offset
    }
}

/// Everything one call's tasks share.
struct Plan {
    m: usize,
    k: usize,
    batch: [usize; RANK],
    axes: usize,
    a: Place,
    b: Place,
    y: Place,
    bias: Option<Place>,
    alpha: Option<f32>,
    beta: Option<f32>,
    /// The binary32 rows of A, per batch, when A arrives in another format.
    rows: Vec<f32>,
}

// SAFETY: the plan names memory the row lends for its whole call.
unsafe impl Sync for Plan {}

impl Plan {
    fn index(&self, mut flat: usize) -> [usize; RANK] {
        let mut index = [0_usize; RANK];
        for axis in (0..self.axes).rev() {
            index[axis] = flat % self.batch[axis];
            flat /= self.batch[axis];
        }
        index
    }

    /// The binary32 row `row` of A in batch `flat`.
    unsafe fn row(&self, flat: usize, row: usize) -> *const f32 {
        if self.rows.is_empty() {
            let index = self.index(flat);
            let offset = self.a.offset(&index[..self.axes], row, 0);
            unsafe {
                self.a
                    .view
                    .base
                    .offset(offset * 4)
                    .cast::<f32>()
                    .cast_const()
            }
        } else {
            unsafe { self.rows.as_ptr().add((flat * self.m + row) * self.k) }
        }
    }

    /// Answers one block: rows `first_row..last_row`, columns
    /// `first..last` of batch `flat`.
    unsafe fn block(
        &self,
        flat: usize,
        first_row: usize,
        last_row: usize,
        first: usize,
        last: usize,
    ) {
        let index = self.index(flat);
        let index = &index[..self.axes];
        let mut rows = [::core::ptr::null::<f32>(); BLOCK_ROWS];
        let count = last_row - first_row;
        for (offset, held) in rows.iter_mut().enumerate().take(count) {
            *held = unsafe { self.row(flat, first_row + offset) };
        }
        let b = Side {
            base: unsafe {
                self.b.view.base.offset(
                    self.b.offset(index, 0, 0)
                        * size(self.b.view.code) as isize,
                )
            },
            code: self.b.view.code,
            depth_stride: self.b.row,
            column_stride: self.b.column,
        };
        let stride = (last - first).div_ceil(16) * 16;
        SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            let (sums, panel) = &mut *scratch;
            if sums.len() < count * stride {
                sums.resize(count * stride, 0.0);
            }
            unsafe {
                if count <= 8 {
                    product(
                        &rows[..count],
                        &b,
                        self.k,
                        first,
                        last,
                        sums.as_mut_ptr(),
                        stride,
                    );
                } else {
                    packed(
                        &rows[..count],
                        &b,
                        self.k,
                        first,
                        last,
                        sums.as_mut_ptr(),
                        stride,
                        panel,
                    );
                }
                self.finish(
                    index,
                    first_row,
                    count,
                    first,
                    last,
                    sums.as_ptr(),
                    stride,
                );
            }
        });
    }

    /// Applies α, β and the bias to a block's raw sums and writes Y.
    unsafe fn finish(
        &self,
        index: &[usize],
        first_row: usize,
        count: usize,
        first: usize,
        last: usize,
        sums: *const f32,
        stride: usize,
    ) {
        #[cfg(target_arch = "x86_64")]
        if crate::kernels::x86::detected() {
            unsafe {
                self.finish_lanes(
                    index, first_row, count, first, last, sums, stride,
                )
            };
            return;
        }
        let y = &self.y;
        for row in 0..count {
            for column in first..last {
                let mut value =
                    unsafe { *sums.add(row * stride + column - first) };
                let out = y.offset(index, first_row + row, column);
                if let Some(alpha) = self.alpha {
                    value *= alpha;
                }
                if let Some(beta) = self.beta {
                    value +=
                        beta * unsafe { get32(y.view.code, y.view.base, out) };
                }
                if let Some(bias) = &self.bias {
                    value += unsafe {
                        get32(
                            bias.view.code,
                            bias.view.base,
                            bias.offset(index, first_row + row, column),
                        )
                    };
                }
                unsafe { put32(y.view.code, y.view.base, out, value) };
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
    unsafe fn finish_lanes(
        &self,
        index: &[usize],
        first_row: usize,
        count: usize,
        first: usize,
        last: usize,
        sums: *const f32,
        stride: usize,
    ) {
        use ::core::arch::x86_64::*;

        use crate::kernels::x86::{gather, lanes, scatter};
        let y = &self.y;
        for row in 0..count {
            let mut column = first;
            while column < last {
                let width = 16.min(last - column);
                let mut value = _mm512_maskz_loadu_ps(
                    lanes(width),
                    sums.add(row * stride + column - first),
                );
                let out = y.offset(index, first_row + row, column);
                if let Some(alpha) = self.alpha {
                    value = _mm512_mul_ps(_mm512_set1_ps(alpha), value);
                }
                if let Some(beta) = self.beta {
                    let held =
                        gather(y.view.code, y.view.base, out, y.column, width);
                    value = _mm512_add_ps(
                        value,
                        _mm512_mul_ps(_mm512_set1_ps(beta), held),
                    );
                }
                if let Some(bias) = &self.bias {
                    let at = bias.offset(index, first_row + row, column);
                    value = _mm512_add_ps(
                        value,
                        gather(
                            bias.view.code,
                            bias.view.base,
                            at,
                            bias.column,
                            width,
                        ),
                    );
                }
                scatter(y.view.code, y.view.base, out, y.column, width, value);
                column += width;
            }
        }
    }
}

/// Decodes rows of A into binary32, `k` values per row, batch-major.
unsafe fn decode_rows(
    a: &Place,
    batch: &[usize],
    axes: usize,
    m: usize,
    k: usize,
) -> Vec<f32> {
    let batches: usize = batch[..axes].iter().product();
    let mut rows = vec![0.0_f32; batches * m * k];
    let into = rows.as_mut_ptr() as usize;
    let total = batches * m;
    let (tasks, each) = pool::split(total, (1 << 16) / k.max(1), 1);
    let decode = |task: usize| {
        let into = into as *mut f32;
        for flat_row in task * each..((task + 1) * each).min(total) {
            let (mut flat, row) = (flat_row / m, flat_row % m);
            let mut index = [0_usize; RANK];
            for axis in (0..axes).rev() {
                index[axis] = flat % batch[axis];
                flat /= batch[axis];
            }
            let start = a.offset(&index[..axes], row, 0);
            unsafe {
                decode_run(
                    a.view.code,
                    a.view.base,
                    start,
                    a.column,
                    k,
                    into.add(flat_row * k),
                )
            };
        }
    };
    pool::run(tasks, total * k >= 1 << 18, &decode);
    rows
}

/// Decodes `count` elements `stride` apart into binary32.
pub(crate) unsafe fn decode_run(
    code: u64,
    base: *const u8,
    start: isize,
    stride: isize,
    count: usize,
    into: *mut f32,
) {
    #[cfg(target_arch = "x86_64")]
    if crate::kernels::x86::detected() && stride == 1 {
        unsafe { decode_lanes(code, base, start, count, into) };
        return;
    }
    for at in 0..count {
        unsafe {
            *into.add(at) = get32(code, base, start + at as isize * stride)
        };
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
unsafe fn decode_lanes(
    code: u64,
    base: *const u8,
    start: isize,
    count: usize,
    into: *mut f32,
) {
    use ::core::arch::x86_64::_mm512_mask_storeu_ps;
    let width = size(code) as isize;
    let mut at = 0;
    while at < count {
        let held = 16.min(count - at);
        let mask = crate::kernels::x86::lanes(held);
        let value = crate::kernels::x86::load(
            code,
            base.offset((start + at as isize) * width),
            mask,
        );
        _mm512_mask_storeu_ps(into.add(at), mask, value);
        at += held;
    }
}

/// The operand in `slot` decoded into binary32, row-major over its extents,
/// in chunks on the worker threads (`math::kernel::decode_operand`).
pub(crate) unsafe fn decoded(
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
    slot: usize,
    count: usize,
) -> Option<Vec<f32>> {
    let mut held = vec![0.0_f32; count];
    let into = held.as_mut_ptr() as usize;
    let lent = bases.map(|base| base as usize);
    let (tasks, each) = pool::split(count, 1 << 14, 1);
    let failed = ::core::sync::atomic::AtomicBool::new(false);
    pool::run(tasks, count >= 1 << 16, &|task| {
        let first = task * each;
        let last = (first + each).min(count);
        let into = unsafe { (into as *mut f32).add(first) };
        let bases = lent.map(|base| base as *mut u8);
        if unsafe { decode_operand(words, &bases, slot, first, last, into) }
            .is_none()
        {
            failed.store(true, ::core::sync::atomic::Ordering::Relaxed);
        }
    });
    (!failed.into_inner()).then_some(held)
}

/// `Gemm` over integer factors into an integer output: every sum exact in
/// 64 bits, the bias added exactly, wrapped to Y's width, as the reference
/// sums it; rows on the worker threads.
unsafe fn integer(
    a: &View,
    b: &View,
    y: &View,
    bias: Option<&View>,
    rank: usize,
    k: usize,
) -> Option<u64> {
    let (m, n) = (y.extents[rank - 2], y.extents[rank - 1]);
    let axes = rank - 2;
    let mut batch = [1_usize; RANK];
    batch[..axes].copy_from_slice(&y.extents[..axes]);
    let batches: usize = batch[..axes].iter().product();
    let (a, b, y) = (
        Place::new(*a, rank),
        Place::new(*b, rank),
        Place::new(*y, rank),
    );
    let bias = bias.map(|bias| Place::new(*bias, rank));
    let total = batches * m;
    let (tasks, each) = pool::split(total, (1 << 16) / (n * k).max(1), 1);
    let narrow = b.view.code == code::I8 && b.column == 1;
    pool::run(
        tasks,
        total.saturating_mul(n).saturating_mul(k) >= 1 << 16,
        &|task| {
            let mut sums = vec![0_i64; n];
            for flat_row in task * each..((task + 1) * each).min(total) {
                let (mut flat, row) =
                    (flat_row / m.max(1), flat_row % m.max(1));
                let mut index = [0_usize; RANK];
                for axis in (0..axes).rev() {
                    index[axis] = flat % batch[axis];
                    flat /= batch[axis];
                }
                let index = &index[..axes];
                sums.fill(0);
                for depth in 0..k {
                    let left = unsafe {
                        get_integer(
                            a.view.code,
                            a.view.base,
                            a.offset(index, row, depth),
                        )
                    };
                    if left == 0 {
                        continue;
                    }
                    let start = b.offset(index, depth, 0);
                    if narrow {
                        let right = unsafe {
                            ::core::slice::from_raw_parts(
                                b.view.base.offset(start).cast::<i8>(),
                                n,
                            )
                        };
                        for (sum, held) in sums.iter_mut().zip(right) {
                            *sum = sum.wrapping_add(
                                left.wrapping_mul(i64::from(*held)),
                            );
                        }
                    } else {
                        for (column, sum) in sums.iter_mut().enumerate() {
                            let right = unsafe {
                                get_integer(
                                    b.view.code,
                                    b.view.base,
                                    start + column as isize * b.column,
                                )
                            };
                            *sum = sum.wrapping_add(left.wrapping_mul(right));
                        }
                    }
                }
                for (column, sum) in sums.iter().enumerate() {
                    let mut value = *sum;
                    if let Some(bias) = &bias {
                        let at = bias.offset(index, row, column);
                        value = value.wrapping_add(unsafe {
                            get_integer(bias.view.code, bias.view.base, at)
                        });
                    }
                    unsafe {
                        set_integer(
                            &y.view,
                            y.offset(index, row, column),
                            value,
                        )
                    };
                }
            }
        },
    );
    Some(status::DONE)
}

/// The `Gemm` row, or nothing for a descriptor outside its roads.
pub(crate) unsafe fn gemm(
    o: &Operands,
    words: &[u64],
    bases: &[*mut u8; OPERANDS],
) -> Option<u64> {
    let (a, b, y) = (o.get(0)?, o.get(1)?, o.get(2)?);
    let bias = o.get(3);
    let alpha = if o.word(0) == 0 { 1.0 } else { o.real(0) };
    let beta = o.real(1);
    let exact = a.integral()
        && b.integral()
        && y.integral()
        && a.bare()
        && b.bare()
        && a.bytewise()
        && b.bytewise()
        && y.bytewise()
        && alpha == 1.0
        && beta == 0.0
        && bias.is_none_or(|bias| {
            bias.integral() && bias.bare() && bias.bytewise()
        });
    if !exact
        && (!a.direct()
            || !y.direct()
            || bias.is_some_and(|bias| !bias.direct()))
    {
        return None;
    }
    let rank = y.rank;
    if rank < 2
        || a.rank != rank
        || b.rank != rank
        || bias.is_some_and(|bias| bias.rank != rank)
    {
        return None;
    }
    let (m, n, k) = (
        y.extents[rank - 2],
        y.extents[rank - 1],
        a.extents[rank - 1],
    );
    if a.extents[rank - 2] != m
        || b.extents[rank - 2] != k
        || b.extents[rank - 1] != n
    {
        return None;
    }
    for axis in 0..rank - 2 {
        for view in [&a, &b] {
            if view.extents[axis] != y.extents[axis] && view.extents[axis] != 1
            {
                return None;
            }
        }
    }
    if let Some(bias) = bias
        && (0..rank).any(|axis| {
            bias.extents[axis] != y.extents[axis] && bias.extents[axis] != 1
        })
    {
        return None;
    }
    if [Some(a), Some(b), bias]
        .iter()
        .flatten()
        .any(|view| view.overlaps(&y))
    {
        return None;
    }
    if m == 0 || n == 0 {
        return Some(status::DONE);
    }
    if exact {
        return unsafe { integer(&a, &b, &y, bias.as_ref(), rank, k) };
    }
    // A B with block scales, zero points or an encoding the roads read
    // through no lane decodes once into binary32: the values the reference
    // multiplies, so every sum keeps its order and its bits.
    let held;
    let b = if b.direct() {
        b
    } else {
        held = unsafe { decoded(words, bases, 1, b.count())? };
        let mut dense = View {
            base: held.as_ptr().cast_mut().cast(),
            code: code::F32,
            scale: None,
            zero: None,
            role: role::READ,
            ..b
        };
        let mut step = 1_isize;
        for axis in (0..b.rank).rev() {
            dense.strides[axis] = step;
            step *= b.extents[axis] as isize;
        }
        dense
    };
    let axes = rank - 2;
    let mut batch = [1_usize; RANK];
    batch[..axes].copy_from_slice(&y.extents[..axes]);
    let batches: usize = batch[..axes].iter().product();
    if batches == 0 {
        return Some(status::DONE);
    }
    let a_place = Place::new(a, rank);
    let rows = if a.code == code::F32 && (a_place.column == 1 || k <= 1) {
        Vec::new()
    } else {
        unsafe { decode_rows(&a_place, &batch, axes, m, k) }
    };
    let plan = Plan {
        m,
        k,
        batch,
        axes,
        a: a_place,
        b: Place::new(b, rank),
        y: Place::new(y, rank),
        bias: bias.map(|bias| Place::new(bias, rank)),
        alpha: (alpha != 1.0).then_some(alpha as f32),
        beta: (beta != 0.0).then_some(beta as f32),
        rows,
    };
    let row_blocks = if m <= 8 { 1 } else { m.div_ceil(BLOCK_ROWS) };
    let block_rows = if m <= 8 { m } else { m.div_ceil(row_blocks) };
    // A product of up to eight rows streams B once and is bound by memory,
    // which half the threads saturate with less contention than all of
    // them; more rows are bound by arithmetic and take every thread.
    let each = if m <= 8 {
        let streams = (pool::threads() / 2).max(1);
        n.div_ceil(streams)
            .max(((1 << 16) / (m * k).max(1)).max(16))
            .div_ceil(16)
            * 16
    } else {
        pool::split(n, 32, 16).1.min(256)
    };
    let chunks = n.div_ceil(each);
    let tasks = batches * row_blocks * chunks;
    let spread = (batches * m * n).saturating_mul(k.max(1)) >= 1 << 18;
    let run = |task: usize| {
        let chunk = task % chunks;
        let block = (task / chunks) % row_blocks;
        let flat = task / (chunks * row_blocks);
        let first_row = block * block_rows;
        let last_row = (first_row + block_rows).min(m);
        let first = chunk * each;
        let last = (first + each).min(n);
        if first_row < last_row && first < last {
            unsafe { plan.block(flat, first_row, last_row, first, last) };
        }
    };
    pool::run(tasks, spread, &run);
    Some(status::DONE)
}
