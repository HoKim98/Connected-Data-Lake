//! The strided views of the dense operands and the tensors that own their
//! storage: the construction of a view over memory, every view of it that
//! moves no element, and the storage of a tensor of one encoding.

#![expect(
    clippy::as_conversions,
    reason = "addresses, extents and strides convert as the dense set \
              converts them, with `as`"
)]

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
#[cfg(feature = "alloc")]
use core::{
    mem::{self, ManuallyDrop},
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

#[cfg(feature = "alloc")]
use crate::consts::{SPARED, SPARED_MOST, SPARES};
use crate::{
    Operand,
    consts::{Code, RANK},
};

/// The storages dropped tensors keep for the next tensors of the set: each
/// slot null or one storage whose first word holds its capacity.
#[cfg(feature = "alloc")]
static SPARE: [AtomicPtr<u64>; SPARES] =
    [const { AtomicPtr::new(ptr::null_mut()) }; SPARES];

/// Words of a road of the set kept for its next call when dropped, as the
/// storage of a [`Tensor`] is kept: the pages of one call serve the next.
#[cfg(feature = "alloc")]
pub(crate) struct Scratch {
    words: Vec<u64>,
}

#[cfg(feature = "alloc")]
impl Scratch {
    /// A scratch of `length` words, a kept storage where one stands, its
    /// words written by its road before any read.
    #[expect(
        clippy::uninit_vec,
        reason = "every road writes each word of its scratch it reads, as \
                  the operators write their freshly allocated outputs"
    )]
    pub(crate) fn new(length: usize) -> Self {
        let words = self::spare(length).unwrap_or_else(|| {
            let mut words = Vec::with_capacity(length);
            // SAFETY: the capacity holds `length` words of a plain `Copy`
            // type; the road writes each word it reads first.
            unsafe { words.set_len(length) };
            words
        });
        Self { words }
    }

    /// The first word of the scratch.
    pub(crate) fn as_mut_ptr(&mut self) -> *mut u64 {
        self.words.as_mut_ptr()
    }
}

#[cfg(feature = "alloc")]
impl Drop for Scratch {
    fn drop(&mut self) {
        self::keep(mem::take(&mut self.words));
    }
}

/// A kept storage of at least `length` words as `length` words, taken out
/// of its slot, if one stands.
#[cfg(feature = "alloc")]
fn spare(length: usize) -> Option<Vec<u64>> {
    for slot in &SPARE {
        let at = slot.swap(ptr::null_mut(), Ordering::Acquire);
        if at.is_null() {
            continue;
        }
        // SAFETY: a kept storage holds its capacity in its first word.
        let capacity = unsafe { at.read() } as usize;
        // SAFETY: the storage is a vector of `capacity` words this slot
        // alone held.
        let mut words = unsafe { Vec::from_raw_parts(at, 0, capacity) };
        if capacity < length {
            self::keep(words);
            continue;
        }
        // SAFETY: the capacity holds `length` words of a plain `Copy` type;
        // the operator writes each element before any read of it.
        unsafe { words.set_len(length) };
        return Some(words);
    }
    None
}

/// Keeps the storage `words` of a dropped tensor in a free slot where its
/// capacity lies within [`SPARED`] and [`SPARED_MOST`] words, else frees it.
#[cfg(feature = "alloc")]
fn keep(words: Vec<u64>) {
    let capacity = words.capacity();
    if !(SPARED..=SPARED_MOST).contains(&capacity) {
        return;
    }
    let mut words = ManuallyDrop::new(words);
    let at = words.as_mut_ptr();
    // SAFETY: the capacity holds its first word.
    unsafe { at.write(capacity as u64) };
    for slot in &SPARE {
        let kept = slot.compare_exchange(
            ptr::null_mut(),
            at,
            Ordering::Release,
            Ordering::Relaxed,
        );
        if kept.is_ok() {
            return;
        }
    }
    // SAFETY: no slot took the storage, which this call alone holds.
    drop(unsafe { Vec::from_raw_parts(at, 0, capacity) });
}

impl Code {
    /// The bytes one block of this encoding spans.
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::F64 | Self::I64 => 8,
            Self::F32 | Self::I32 => 4,
            Self::Bf16 | Self::F16 | Self::I16 => 2,
            Self::Q4_0 => 18,
            Self::Q8_0 => 34,
            _ => 1,
        }
    }

    /// The elements one block of this encoding holds.
    #[must_use]
    pub const fn elements(self) -> usize {
        match self {
            Self::E2m1 | Self::I4 | Self::U4 => 2,
            Self::Q4_0 | Self::Q8_0 => 32,
            _ => 1,
        }
    }
}

/// The row-major strides of `extents` over its first `rank` axes.
fn contiguous(extents: &[usize; RANK], rank: usize) -> [isize; RANK] {
    let mut strides = [0_isize; RANK];
    let mut step = 1_isize;
    for axis in (0..rank).rev() {
        strides[axis] = step;
        step *= extents[axis] as isize;
    }
    strides
}

/// The strided layout of a dense [`Operand`]: its construction over memory
/// and every view of it that moves no element.
pub trait Layout: Sized {
    /// The view at `address` over `extents` with `strides` (missing strides
    /// read zero).
    fn new(
        address: u64,
        encoding: Code,
        extents: &[usize],
        strides: &[isize],
    ) -> Self;

    /// The row-major view at `address` over `extents`.
    fn dense(address: u64, encoding: Code, extents: &[usize]) -> Self;

    /// The one-axis view of `values` read in `encoding`.
    fn of<T>(values: &[T], encoding: Code) -> Self;

    /// The one-axis view of `values` written in `encoding`.
    fn of_mut<T>(values: &mut [T], encoding: Code) -> Self;

    /// The one-axis binary32 view of `values`.
    fn f32(values: &[f32]) -> Self;

    /// The one-axis binary32 view of `values` for writing.
    fn f32_mut(values: &mut [f32]) -> Self;

    /// The view `offset` elements past this one over `extents` with
    /// `strides`.
    #[must_use]
    fn strided(
        self,
        offset: usize,
        extents: &[usize],
        strides: &[isize],
    ) -> Self;

    /// The row-major view of the same address over `extents`.
    #[must_use]
    fn shape(self, extents: &[usize]) -> Self;

    /// The extents of the named axes.
    fn sizes(&self) -> &[usize];

    /// The elements the view names.
    fn count(&self) -> usize;

    /// Whether the view walks its elements in row-major order.
    fn is_contiguous(&self) -> bool;

    /// `view(extents)`: the row-major view over `extents`.
    #[must_use]
    fn view(self, extents: &[usize]) -> Self;

    /// The axes in the order `order` names.
    #[must_use]
    fn permute(self, order: &[usize]) -> Self;

    /// The axes `a` and `b` swapped.
    #[must_use]
    fn transpose(self, a: usize, b: usize) -> Self;

    /// The view broadcast to `extents`, new axes leading.
    #[must_use]
    fn expand(self, extents: &[usize]) -> Self;

    /// The elements `start..end` by `step` of axis `axis`.
    #[must_use]
    fn slice(self, axis: usize, start: usize, end: usize, step: usize) -> Self;

    /// The element `index` of axis `axis`, that axis dropped.
    #[must_use]
    fn select(self, axis: usize, index: usize) -> Self;

    /// A new axis of extent one before axis `axis`.
    #[must_use]
    fn unsqueeze(self, axis: usize) -> Self;

    /// Axis `axis` dropped where its extent is one.
    #[must_use]
    fn squeeze(self, axis: usize) -> Self;

    /// Leading axes of extent one up to `rank` axes.
    #[must_use]
    fn lifted(self, rank: usize) -> Self;

    /// The axes bitmask of `axes` over this view, every axis where `axes`
    /// is empty.
    #[must_use]
    fn axes_mask(&self, axes: &[usize]) -> u64;

    /// This view of an output at the rank of `x`, extent one at each axis
    /// `mask` folds: an output of the rank of `x` keeps its folded axes, an
    /// output of fewer axes drops them.
    #[must_use]
    fn reduced(self, x: Self, mask: u64) -> Self;

    /// `x.view(*x.shape[:-1], first, second)`: the last axis of this view
    /// split in two, its stride kept.
    #[must_use]
    fn split_last(self, first: usize, second: usize) -> Option<Self>;
}

impl Layout for Operand {
    #[inline(always)]
    fn new(
        address: u64,
        encoding: Code,
        extents: &[usize],
        strides: &[isize],
    ) -> Self {
        let rank = extents.len().min(RANK);
        let mut view = Self {
            address,
            encoding,
            rank,
            extents: [1; RANK],
            strides: [0; RANK],
        };
        view.extents[..rank].copy_from_slice(&extents[..rank]);
        for (axis, stride) in view.strides.iter_mut().enumerate().take(rank) {
            *stride = strides.get(axis).copied().unwrap_or(0);
        }
        view
    }

    #[inline(always)]
    fn dense(address: u64, encoding: Code, extents: &[usize]) -> Self {
        let mut view = Self::new(address, encoding, extents, &[]);
        view.strides = contiguous(&view.extents, view.rank);
        view
    }

    fn of<T>(values: &[T], encoding: Code) -> Self {
        let count =
            size_of_val(values) * encoding.elements() / encoding.bytes();
        Self::dense(values.as_ptr() as usize as u64, encoding, &[count])
    }

    fn of_mut<T>(values: &mut [T], encoding: Code) -> Self {
        let count =
            size_of_val(values) * encoding.elements() / encoding.bytes();
        Self::dense(values.as_mut_ptr() as usize as u64, encoding, &[count])
    }

    fn f32(values: &[f32]) -> Self {
        Self::of(values, Code::F32)
    }

    fn f32_mut(values: &mut [f32]) -> Self {
        Self::of_mut(values, Code::F32)
    }

    fn strided(
        self,
        offset: usize,
        extents: &[usize],
        strides: &[isize],
    ) -> Self {
        Self::new(
            self.address
                + (offset * self.encoding.bytes() / self.encoding.elements())
                    as u64,
            self.encoding,
            extents,
            strides,
        )
    }

    fn shape(self, extents: &[usize]) -> Self {
        Self::dense(self.address, self.encoding, extents)
    }

    fn sizes(&self) -> &[usize] {
        &self.extents[..self.rank]
    }

    fn count(&self) -> usize {
        self.sizes().iter().product()
    }

    fn is_contiguous(&self) -> bool {
        let expected = contiguous(&self.extents, self.rank);
        for axis in 0..self.rank {
            if self.extents[axis] != 1 && self.strides[axis] != expected[axis] {
                return false;
            }
        }
        true
    }

    fn view(self, extents: &[usize]) -> Self {
        self.shape(extents)
    }

    fn permute(self, order: &[usize]) -> Self {
        let mut view = self;
        for (axis, &from) in order.iter().enumerate().take(self.rank) {
            view.extents[axis] = self.extents[from];
            view.strides[axis] = self.strides[from];
        }
        view
    }

    fn transpose(self, a: usize, b: usize) -> Self {
        let mut view = self;
        view.extents.swap(a, b);
        view.strides.swap(a, b);
        view
    }

    fn expand(self, extents: &[usize]) -> Self {
        let rank = extents.len().min(RANK);
        let lead = rank.saturating_sub(self.rank);
        let mut view = Self {
            rank,
            extents: [1; RANK],
            strides: [0; RANK],
            ..self
        };
        for axis in 0..rank {
            view.extents[axis] = extents[axis];
            if axis >= lead {
                let from = axis - lead;
                view.strides[axis] =
                    if self.extents[from] == 1 && extents[axis] != 1 {
                        0
                    } else {
                        self.strides[from]
                    };
            }
        }
        view
    }

    fn slice(self, axis: usize, start: usize, end: usize, step: usize) -> Self {
        let mut view = offset_by(self, self.strides[axis] * start as isize);
        let step = step.max(1);
        view.extents[axis] = end
            .min(self.extents[axis])
            .saturating_sub(start)
            .div_ceil(step);
        view.strides[axis] = self.strides[axis] * step as isize;
        view
    }

    fn select(self, axis: usize, index: usize) -> Self {
        let mut view = offset_by(self, self.strides[axis] * index as isize);
        for at in axis..self.rank.saturating_sub(1) {
            view.extents[at] = view.extents[at + 1];
            view.strides[at] = view.strides[at + 1];
        }
        view.rank -= 1;
        view.extents[view.rank] = 1;
        view.strides[view.rank] = 0;
        view
    }

    fn unsqueeze(self, axis: usize) -> Self {
        let mut view = self;
        for at in (axis..self.rank).rev() {
            view.extents[at + 1] = view.extents[at];
            view.strides[at + 1] = view.strides[at];
        }
        view.extents[axis] = 1;
        view.strides[axis] = 0;
        view.rank += 1;
        view
    }

    fn squeeze(self, axis: usize) -> Self {
        if self.extents[axis] == 1 {
            Layout::select(self, axis, 0)
        } else {
            self
        }
    }

    fn lifted(self, rank: usize) -> Self {
        let mut view = self;
        while view.rank < rank {
            view = view.unsqueeze(0);
        }
        view
    }

    fn axes_mask(&self, axes: &[usize]) -> u64 {
        let mut mask = 0_u64;
        for &axis in axes {
            mask |= 1 << axis;
        }
        if axes.is_empty() {
            mask = (1 << self.rank) - 1;
        }
        mask
    }

    fn reduced(self, x: Self, mask: u64) -> Self {
        let keep = self.rank == x.rank;
        let mut y = Operand {
            rank: x.rank,
            extents: [1; RANK],
            strides: [0; RANK],
            ..self
        };
        let mut from = 0;
        for axis in 0..x.rank {
            if mask >> axis & 1 == 1 {
                if keep {
                    from += 1;
                }
                continue;
            }
            y.extents[axis] = x.extents[axis];
            y.strides[axis] = self.strides[from];
            from += 1;
        }
        y
    }

    fn split_last(self, first: usize, second: usize) -> Option<Self> {
        let rank = self.rank;
        let stride = self.strides[rank - 1];
        let mut extents = self.extents;
        let mut strides = self.strides;
        extents[rank - 1] = first;
        extents[rank] = second;
        strides[rank - 1] =
            stride.checked_mul(isize::try_from(second).ok()?)?;
        strides[rank] = stride;
        Some(Operand::new(
            self.address,
            self.encoding,
            &extents[..=rank],
            &strides[..=rank],
        ))
    }
}

/// The view `elements` elements past `view`.
fn offset_by(view: Operand, elements: isize) -> Operand {
    let encoding = view.encoding;
    Operand {
        address: (view.address as i64
            + (elements * encoding.bytes() as isize
                / encoding.elements() as isize) as i64) as u64,
        ..view
    }
}

/// One binary64 scalar held in memory for an operand slot.
pub struct Held {
    /// The value.
    pub value: [f64; 1],
}

impl Held {
    /// The scalar broadcast over the extents of `out`.
    pub fn view(&self, out: &Operand) -> Operand {
        Operand::new(self.value.as_ptr() as usize as u64, Code::F64, &[], &[])
            .expand(out.sizes())
    }
}

/// One owned tensor: its words, its encoding and its row-major extents.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct Tensor {
    words: Vec<u64>,
    encoding: Code,
    rank: usize,
    extents: [usize; RANK],
}

/// The storage of a dropped tensor kept for the next tensor ([`keep`]).
#[cfg(feature = "alloc")]
impl Drop for Tensor {
    fn drop(&mut self) {
        self::keep(mem::take(&mut self.words));
    }
}

#[cfg(feature = "alloc")]
impl Tensor {
    /// The words a tensor of `count` elements in `encoding` spans.
    fn words(encoding: Code, count: usize) -> usize {
        (count * encoding.bytes())
            .div_ceil(encoding.elements())
            .div_ceil(size_of::<u64>())
    }

    /// The extents held at full rank and their rank.
    fn held(extents: &[usize]) -> [usize; RANK] {
        let rank = extents.len().min(RANK);
        let mut held = [1_usize; RANK];
        held[..rank].copy_from_slice(&extents[..rank]);
        held
    }

    /// A zeroed tensor of `extents` in `encoding`.
    #[must_use]
    pub fn new(encoding: Code, extents: &[usize]) -> Self {
        let held = Self::held(extents);
        let rank = extents.len().min(RANK);
        let count: usize = held[..rank].iter().product();
        Self {
            words: vec![0_u64; Self::words(encoding, count)],
            encoding,
            rank,
            extents: held,
        }
    }

    /// A tensor of `extents` in `encoding` whose operator writes every
    /// element before any read.
    #[expect(
        clippy::uninit_vec,
        reason = "every operator writes each element of its output before \
                  any read, as the reference's freshly allocated output"
    )]
    #[must_use]
    pub fn empty(encoding: Code, extents: &[usize]) -> Self {
        let held = Self::held(extents);
        let rank = extents.len().min(RANK);
        let count: usize = held[..rank].iter().product();
        let length = Self::words(encoding, count);
        let kept = (SPARED..=SPARED_MOST)
            .contains(&length)
            .then(|| self::spare(length))
            .flatten();
        let words = kept.unwrap_or_else(|| {
            let mut words = Vec::with_capacity(length);
            // SAFETY: the capacity holds `length` words of a plain `Copy`
            // type; the operator writes each element before any read of it,
            // as the reference's freshly allocated output.
            unsafe { words.set_len(length) };
            words
        });
        Self {
            words,
            encoding,
            rank,
            extents: held,
        }
    }

    /// A tensor of `extents` in `encoding` holding `values`.
    #[must_use]
    pub fn from_bytes(
        encoding: Code,
        extents: &[usize],
        values: &[u8],
    ) -> Self {
        let mut tensor = Self::new(encoding, extents);
        let bytes = tensor.bytes_mut();
        let count = bytes.len().min(values.len());
        bytes[..count].copy_from_slice(&values[..count]);
        tensor
    }

    /// An `I64` tensor of `extents` holding `values`.
    #[must_use]
    pub fn from_i64(extents: &[usize], values: &[i64]) -> Self {
        let mut tensor = Self::new(Code::I64, extents);
        for (word, value) in tensor.words.iter_mut().zip(values) {
            *word = *value as u64;
        }
        tensor
    }

    /// The same storage over `extents`.
    #[must_use]
    pub fn reshaped(mut self, extents: &[usize]) -> Self {
        self.extents = Self::held(extents);
        self.rank = extents.len().min(RANK);
        self
    }

    /// The row-major view of the tensor for reading.
    #[must_use]
    pub fn view(&self) -> Operand {
        Operand::dense(
            self.words.as_ptr() as usize as u64,
            self.encoding,
            self.sizes(),
        )
    }

    /// The row-major view of the tensor for writing.
    #[must_use]
    pub fn out(&mut self) -> Operand {
        Operand::dense(
            self.words.as_mut_ptr() as usize as u64,
            self.encoding,
            &self.extents[..self.rank],
        )
    }

    /// The extents.
    #[must_use]
    pub fn sizes(&self) -> &[usize] {
        &self.extents[..self.rank]
    }

    /// The encoding.
    #[must_use]
    pub fn encoding(&self) -> Code {
        self.encoding
    }

    /// The bytes of every element.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        let count: usize = self.sizes().iter().product();
        let length =
            (count * self.encoding.bytes()).div_ceil(self.encoding.elements());
        // SAFETY: the words hold at least `length` bytes.
        unsafe {
            core::slice::from_raw_parts(
                self.words.as_ptr().cast::<u8>(),
                length,
            )
        }
    }

    /// The bytes of every element for writing.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        let count: usize = self.sizes().iter().product();
        let length =
            (count * self.encoding.bytes()).div_ceil(self.encoding.elements());
        // SAFETY: as above.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.words.as_mut_ptr().cast::<u8>(),
                length,
            )
        }
    }

    /// The elements of an `I64` tensor.
    #[must_use]
    pub fn integers(&self) -> &[i64] {
        let count: usize = self.sizes().iter().product();
        // SAFETY: the storage is eight-byte aligned and holds `count` words.
        unsafe {
            core::slice::from_raw_parts(
                self.words.as_ptr().cast::<i64>(),
                count.min(self.words.len()),
            )
        }
    }

    /// The elements of a 16-bit tensor.
    #[must_use]
    pub fn halves(&self) -> &[u16] {
        let bytes = self.bytes();
        // SAFETY: the storage is eight-byte aligned and holds `len / 2`
        // halves.
        unsafe {
            core::slice::from_raw_parts(
                bytes.as_ptr().cast::<u16>(),
                bytes.len() / 2,
            )
        }
    }
}
