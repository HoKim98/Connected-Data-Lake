//! One descriptor read out of its words over the bases the caller resolved.

use ::wasm_direct_core::math::kernel::{
    ATTRIBUTES, OPERAND_WORDS, OPERANDS, RANK, code, role,
};
use std::prelude::rust_2024::*;

/// One operand of a descriptor.
#[derive(Clone, Copy)]
pub(crate) struct View {
    /// The host address of element `(0, .., 0)`.
    pub base: *mut u8,
    /// The encoding code.
    pub code: u64,
    /// The slot holding this operand's block scales.
    pub scale: Option<usize>,
    /// The slot holding this operand's block zero points.
    pub zero: Option<usize>,
    /// What the row does with the operand.
    pub role: u64,
    /// Whether writes round toward zero.
    pub toward_zero: bool,
    /// How many axes the operand names.
    pub rank: usize,
    /// The extent of every axis, outermost first.
    pub extents: [usize; RANK],
    /// The stride of every axis, in elements.
    pub strides: [isize; RANK],
}

impl View {
    const EMPTY: Self = Self {
        base: ::core::ptr::null_mut(),
        code: 0,
        scale: None,
        zero: None,
        role: role::ABSENT,
        toward_zero: false,
        rank: 0,
        extents: [1; RANK],
        strides: [0; RANK],
    };

    /// The element offset of one index, outermost axis first.
    #[inline(always)]
    pub fn offset(&self, index: &[usize]) -> isize {
        index
            .iter()
            .zip(&self.strides[..self.rank])
            .map(|(position, stride)| *position as isize * stride)
            .sum()
    }

    /// How many elements the view names.
    pub fn count(&self) -> usize {
        self.extents[..self.rank].iter().product()
    }

    /// Whether the encoding holds an integer and no float.
    pub fn integral(&self) -> bool {
        matches!(
            self.code,
            code::I8
                | code::U8
                | code::I16
                | code::I32
                | code::I64
                | code::BOOL8
                | code::I4
                | code::U4
        )
    }

    /// Whether the operand holds binary32, bfloat16 or binary16 elements
    /// with no block scale: the encodings every vector road reads and writes.
    pub fn direct(&self) -> bool {
        self.bare() && matches!(self.code, code::F32 | code::BF16 | code::F16)
    }

    /// Whether every element reads as its code alone: no block scale and no
    /// zero point.
    pub fn bare(&self) -> bool {
        self.scale.is_none() && self.zero.is_none()
    }

    /// Whether every element is byte aligned and decodes alone, with no
    /// block scale: the encodings the copy roads move.
    pub fn bytewise(&self) -> bool {
        self.bare()
            && matches!(
                self.code,
                code::F32
                    | code::F64
                    | code::BF16
                    | code::F16
                    | code::F8E4M3
                    | code::F8E5M2
                    | code::I8
                    | code::U8
                    | code::I16
                    | code::I32
                    | code::I64
                    | code::BOOL8
            )
    }

    /// The bytes one element spans, for a byte-aligned encoding.
    pub fn size(&self) -> usize {
        crate::kernels::element::size(self.code)
    }

    /// The host byte range the view's elements span (four-bit codes two to a
    /// byte), and nothing for a view of no elements.
    pub fn span(&self) -> Option<(usize, usize)> {
        let mut low = 0_isize;
        let mut high = 0_isize;
        for axis in 0..self.rank {
            if self.extents[axis] == 0 {
                return None;
            }
            let reach = self.strides[axis] * (self.extents[axis] as isize - 1);
            if reach < 0 {
                low += reach;
            } else {
                high += reach;
            }
        }
        if matches!(self.code, code::E2M1 | code::I4 | code::U4) {
            // Two four-bit codes share each byte.
            let start =
                (self.base as isize).wrapping_add(low.div_euclid(2)) as usize;
            let end = (self.base as isize).wrapping_add(high.div_euclid(2) + 1)
                as usize;
            return Some((start, end));
        }
        let size = self.size().max(1) as isize;
        let start = (self.base as isize).wrapping_add(low * size) as usize;
        let end = (self.base as isize).wrapping_add((high + 1) * size) as usize;
        Some((start, end))
    }

    /// Whether the elements of two views share a byte.
    pub fn overlaps(&self, other: &View) -> bool {
        match (self.span(), other.span()) {
            (Some((a, b)), Some((c, d))) => a < d && c < b,
            _ => false,
        }
    }

    /// The stride of one axis as the broadcasting reader sees it: an axis of
    /// extent one pins its index at zero.
    pub fn reach(&self, axis: usize) -> isize {
        if self.extents[axis] == 1 {
            0
        } else {
            self.strides[axis]
        }
    }
}

/// Every operand of one descriptor, plus its row tag and attributes.
pub(crate) struct Operands {
    /// The row tag the head word names.
    pub tag: u16,
    views: [Option<View>; OPERANDS],
    attributes: [u64; ATTRIBUTES],
}

impl Operands {
    /// Reads the descriptor `words` over the resolved `bases`, and nothing
    /// for words the reference body calls malformed.
    pub fn read(words: &[u64], bases: &[*mut u8; OPERANDS]) -> Option<Self> {
        let head = *words.first()?;
        let operands = ((head >> 16) & 0xff) as usize;
        let attributes = ((head >> 24) & 0xff) as usize;
        if operands > OPERANDS || attributes > ATTRIBUTES {
            return None;
        }
        if words.len() < 1 + operands * OPERAND_WORDS + attributes {
            return None;
        }
        let mut views = [None; OPERANDS];
        for (slot, held) in views.iter_mut().enumerate().take(operands) {
            let record = &words
                [1 + slot * OPERAND_WORDS..1 + (slot + 1) * OPERAND_WORDS];
            if record[15] == role::ABSENT {
                continue;
            }
            let rank = usize::try_from(record[2]).ok()?;
            if rank > RANK {
                return None;
            }
            let mut view = View::EMPTY;
            view.base = bases[slot];
            view.code = record[1] & 0xff;
            view.scale = match (record[1] >> 8) & 0xff {
                0 => None,
                slot => Some(slot as usize - 1),
            };
            view.zero = match (record[1] >> 24) & 0xff {
                0 => None,
                slot => Some(slot as usize - 1),
            };
            view.role = record[15];
            view.toward_zero = (record[1] >> 16) & 0xf == 1;
            view.rank = rank;
            for axis in 0..rank {
                view.extents[axis] = usize::try_from(record[3 + axis]).ok()?;
                view.strides[axis] = record[9 + axis] as i64 as isize;
            }
            if !matches!(view.code, 1..=18) {
                return None;
            }
            *held = Some(view);
        }
        let mut held = [0_u64; ATTRIBUTES];
        let start = 1 + operands * OPERAND_WORDS;
        held[..attributes].copy_from_slice(&words[start..start + attributes]);
        Some(Self {
            tag: head as u16,
            views,
            attributes: held,
        })
    }

    /// The operand in one slot.
    pub fn get(&self, slot: usize) -> Option<View> {
        self.views[slot]
    }

    /// One attribute word.
    pub fn word(&self, index: usize) -> u64 {
        self.attributes[index]
    }

    /// One attribute as the binary64 value its bits hold.
    pub fn real(&self, index: usize) -> f64 {
        f64::from_bits(self.attributes[index])
    }

    /// Whether any present operand carries a block scale or a zero point.
    pub fn scaled(&self) -> bool {
        self.views.iter().flatten().any(|view| !view.bare())
    }
}

/// Steps a row-major index over `extents`, answering `false` past the end.
#[inline(always)]
pub(crate) fn advance(index: &mut [usize], extents: &[usize]) -> bool {
    for axis in (0..index.len()).rev() {
        index[axis] += 1;
        if index[axis] < extents[axis] {
            return true;
        }
        index[axis] = 0;
    }
    false
}

/// The offset of a broadcasting operand at a full index of the output it
/// fits: its own extent of one pins the axis.
#[inline(always)]
pub(crate) fn broadcast_offset(index: &[usize], view: &View) -> isize {
    let lead = index.len().saturating_sub(view.rank);
    let mut offset = 0_isize;
    for axis in 0..view.rank {
        if view.extents[axis] != 1 {
            offset += index[axis + lead] as isize * view.strides[axis];
        }
    }
    offset
}

/// Whether `view` broadcasts onto `y`: each extent equal or one.
pub(crate) fn fits(view: &View, y: &View) -> bool {
    view.rank <= y.rank
        && (0..view.rank).all(|axis| {
            let extent = view.extents[axis];
            extent == 1 || extent == y.extents[axis + y.rank - view.rank]
        })
}

/// The stride a broadcasting operand advances by along axis `axis` of the
/// output it fits.
#[inline(always)]
pub(crate) fn broadcast_stride(view: &View, axis: usize, rank: usize) -> isize {
    let lead = rank - view.rank;
    if axis < lead {
        0
    } else {
        view.reach(axis - lead)
    }
}

// SAFETY: a view names memory the row lends for its whole call, and the
// roads that share a view across threads write disjoint elements of it.
unsafe impl Send for View {}
// SAFETY: as above.
unsafe impl Sync for View {}
