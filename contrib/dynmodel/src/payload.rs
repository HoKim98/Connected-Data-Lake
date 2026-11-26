//! A dtype, shape and borrowed byte range common to checkpoint importers.

use wasm_direct_core::math::dense::{
    Copies, Operand,
    consts::{Code, RANK as AXES, Rounding, Status},
};

use crate::consts::{ONE, ZERO};

/// The encoding of the elements of a checkpoint tensor: the encoding code of
/// the dense set its bytes hold, and the bytes and elements of one block.
pub trait Encoding: Copy {
    /// The encoding code of the dense set.
    fn code(self) -> Code;

    /// Encoded bytes per block.
    fn bytes(self) -> usize;

    /// Elements per block.
    fn elements(self) -> usize;
}

impl Encoding for Code {
    #[inline(always)]
    fn code(self) -> Code {
        self
    }

    #[inline(always)]
    fn bytes(self) -> usize {
        match self {
            Code::F64 | Code::I64 => 8,
            Code::F32 | Code::I32 => 4,
            Code::Bf16 | Code::F16 | Code::I16 => 2,
            Code::Q4_0 => 18,
            Code::Q8_0 => 34,
            _ => ONE,
        }
    }

    #[inline(always)]
    fn elements(self) -> usize {
        match self {
            Code::E2m1 | Code::I4 | Code::U4 => 2,
            Code::Q4_0 | Code::Q8_0 => 32,
            _ => ONE,
        }
    }
}

/// Counts the scalars a row-major shape holds, and stops on an overflow.
///
/// A zero extent answers zero before any product runs, so a shape with an
/// empty axis counts zero whatever its other extents are.
pub(crate) fn elements(dimensions: &[usize]) -> Option<usize> {
    if dimensions.contains(&ZERO) {
        return Some(ZERO);
    }
    dimensions
        .iter()
        .try_fold(ONE, |size, &axis| size.checked_mul(axis))
}

/// One checked tensor descriptor of a checkpoint index: its name, its shape,
/// its encoding and its byte range within the tensor data.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Entry<N, const RANK: usize> {
    /// The tensor name.
    pub(crate) name: N,

    /// The row-major extents, of which the first `rank` are in use.
    pub(crate) dimensions: [usize; RANK],

    /// How many extents the tensor has.
    pub(crate) rank: usize,

    /// The scalar encoding.
    pub(crate) dtype: Code,

    /// The first byte within the tensor data.
    pub(crate) start: usize,

    /// The byte after the last within the tensor data.
    pub(crate) end: usize,
}

impl<N, const RANK: usize> Entry<N, RANK> {
    /// Resolves this descriptor over the tensor data at rank `DIMENSIONS`.
    pub(crate) fn payload<'a, const DIMENSIONS: usize>(
        &self,
        data: &'a [u8],
    ) -> Option<Payload<'a, DIMENSIONS, Code>> {
        if self.rank != DIMENSIONS {
            return None;
        }
        Payload::new(
            data.get(self.start..self.end)?,
            self.dimensions.get(..DIMENSIONS)?.try_into().ok()?,
            self.dtype,
        )
    }

    /// The byte range this descriptor covers, the order an index sorts by.
    pub(crate) const fn span(&self) -> (usize, usize) {
        (self.start, self.end)
    }
}

/// The checked tensor descriptors of one checkpoint index, in caller-chosen
/// const capacity.
#[derive(Debug)]
pub(crate) struct Entries<N, const TENSORS: usize, const RANK: usize> {
    entries: [Option<Entry<N, RANK>>; TENSORS],
    len: usize,
}

impl<N: Copy + PartialEq, const TENSORS: usize, const RANK: usize>
    Entries<N, TENSORS, RANK>
{
    /// Starts an empty table.
    pub(crate) const fn new() -> Self {
        Self {
            entries: [None; TENSORS],
            len: ZERO,
        }
    }

    /// Answers whether a descriptor of this name stands in the table.
    pub(crate) fn contains(&self, name: N) -> bool {
        self.find(|other| *other == name).is_some()
    }

    /// Appends one descriptor, and stops on a full table.
    pub(crate) fn push(&mut self, entry: Entry<N, RANK>) -> Option<()> {
        *self.entries.get_mut(self.len)? = Some(entry);
        self.len += ONE;
        Some(())
    }

    /// Sorts the descriptors by byte range and checks them against tensor
    /// data of `data_len` bytes: the ranges stay disjoint and inside the
    /// data, and `contiguous` additionally has them tile it exactly.
    pub(crate) fn layout(
        &mut self,
        data_len: usize,
        contiguous: bool,
    ) -> Option<()> {
        let entries = self.entries.get_mut(..self.len)?;
        entries.sort_unstable_by_key(|entry| entry.map(|entry| entry.span()));
        let mut end = ZERO;
        for entry in entries.iter().flatten() {
            if entry.start < end
                || (contiguous && entry.start != end)
                || entry.end > data_len
            {
                return None;
            }
            end = entry.end;
        }
        (!contiguous || end == data_len).then_some(())
    }

    /// The number of descriptors.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Finds the descriptor whose name `matches` accepts.
    pub(crate) fn find(
        &self,
        matches: impl Fn(&N) -> bool,
    ) -> Option<&Entry<N, RANK>> {
        self.entries
            .get(..self.len)?
            .iter()
            .flatten()
            .find(|entry| matches(&entry.name))
    }
}

/// Encoded tensor bytes with their checked shape.
#[derive(Debug)]
pub struct Payload<'a, const RANK: usize, E> {
    dimensions: [usize; RANK],
    bytes: &'a [u8],
    encoding: E,
}

impl<'a, const RANK: usize, E: Encoding> Payload<'a, RANK, E> {
    /// Pairs encoded bytes with a shape whose scalar count matches them.
    pub fn new(
        bytes: &'a [u8],
        dimensions: [usize; RANK],
        encoding: E,
    ) -> Option<Self> {
        let count = elements(&dimensions)?;
        let width = encoding.bytes();
        if bytes.len() % width != ZERO
            || (bytes.len() / width).checked_mul(encoding.elements())? != count
        {
            return None;
        }
        Some(Self {
            dimensions,
            bytes,
            encoding,
        })
    }

    /// The row-major shape.
    pub fn dimensions(&self) -> &[usize; RANK] {
        &self.dimensions
    }

    /// The encoded bytes.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The encoding of the bytes.
    pub fn encoding(&self) -> E {
        self.encoding
    }

    /// Decodes into caller-owned storage through the copy of the dense set
    /// and answers the binary32 operand of the decoded tensor.
    pub fn decode_into(&self, output: &mut [f32]) -> Option<Operand> {
        let count = elements(&self.dimensions)?;
        if output.len() != count || RANK > AXES {
            return None;
        }
        ::wasm_direct_core::tracing::debug!(
            rank = RANK,
            elements = output.len(),
            "decoding tensor payload"
        );
        let mut x = Operand {
            address: u64::try_from(self.bytes.as_ptr().expose_provenance())
                .ok()?,
            encoding: self.encoding.code(),
            rank: ONE,
            extents: [ONE; AXES],
            strides: [0; AXES],
        };
        x.extents[ZERO] = count;
        x.strides[ZERO] = 1;
        let y = Operand {
            address: u64::try_from(output.as_mut_ptr().expose_provenance())
                .ok()?,
            encoding: Code::F32,
            ..x
        };
        (Copies::<{ Rounding::Kept }>::copy(y, x) == Status::Done)
            .then_some(())?;
        let mut shaped = Operand {
            rank: RANK,
            extents: [ONE; AXES],
            ..y
        };
        let mut stride = 1_isize;
        for axis in (ZERO..RANK).rev() {
            shaped.extents[axis] = self.dimensions[axis];
            shaped.strides[axis] = stride;
            stride *= isize::try_from(self.dimensions[axis]).ok()?;
        }
        Some(shaped)
    }
}
