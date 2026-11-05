//! Tensor placement types shared by the compiler and the resident loader:
//! where a tensor's bytes sit in a stage's memory blocks, how a strided host
//! range maps onto per-chip device ranges, and the tags that pair the axes of
//! the two sides.

use alloc::{string::String, vec::Vec};

/// A tensor's bytes inside one memory block of a stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TaskTensorBinding {
    pub(crate) tensor_index: u64,
    pub(crate) block_index: u64,
    pub(crate) offset: u64,
    pub(crate) size_in_bytes: u64,
}

/// A byte range of one memory block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockRange {
    pub(crate) block_index: u64,
    pub(crate) offset: u64,
    pub(crate) size_in_bytes: u64,
}

/// The label that pairs a host axis with the chip axis it distributes over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AxisTag {
    None,
    Broadcast,
    LabelStride { label: String, stride: u64 },
}

/// A chip axis: its tag and its extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TaggedAxis {
    pub(crate) tag: AxisTag,
    pub(crate) size: u64,
}

/// A host axis: its tag, its extent and its stride in elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StridedAxis {
    pub(crate) tag: AxisTag,
    pub(crate) size: u64,
    pub(crate) stride: u64,
}

/// A strided range: its axes and its starting element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StridedShape {
    pub(crate) axes: Vec<StridedAxis>,
    pub(crate) offset: u64,
}

/// A tensor spread over chips: the chip axes and each chip's strided range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DistributedShape {
    pub(crate) inter_chip_axes: Vec<TaggedAxis>,
    pub(crate) intra_chip_axes: StridedShape,
}

/// One side of a copy: strided axes from a base element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CopySlice {
    pub(crate) axes: Vec<StridedAxis>,
    pub(crate) base: u64,
}

/// One copy between a host slice and a device slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CopyFragment {
    pub(crate) source: CopySlice,
    pub(crate) destination: CopySlice,
}
