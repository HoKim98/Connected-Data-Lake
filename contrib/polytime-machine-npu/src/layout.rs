//! Tensor placement types shared by the compiler and the resident loader:
//! where a tensor's bytes sit in a stage's memory blocks, how a strided host
//! range maps onto per-chip device ranges, and the tags that pair the axes of
//! the two sides.

use alloc::{string::String, vec::Vec};

/// A tensor's bytes inside one memory block of a stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTensorBinding {
    pub tensor_index: u64,
    pub block_index: u64,
    pub offset: u64,
    pub size_in_bytes: u64,
}

/// A byte range of one memory block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRange {
    pub block_index: u64,
    pub offset: u64,
    pub size_in_bytes: u64,
}

/// The label that pairs a host axis with the chip axis it distributes over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AxisTag {
    None,
    Broadcast,
    LabelStride { label: String, stride: u64 },
}

/// A chip axis: its tag and its extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedAxis {
    pub tag: AxisTag,
    pub size: u64,
}

/// A host axis: its tag, its extent and its stride in elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StridedAxis {
    pub tag: AxisTag,
    pub size: u64,
    pub stride: u64,
}

/// A strided range: its axes and its starting element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StridedShape {
    pub axes: Vec<StridedAxis>,
    pub offset: u64,
}

/// A tensor spread over chips: the chip axes and each chip's strided range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributedShape {
    pub inter_chip_axes: Vec<TaggedAxis>,
    pub intra_chip_axes: StridedShape,
}

/// One side of a copy: strided axes from a base element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopySlice {
    pub axes: Vec<StridedAxis>,
    pub base: u64,
}

/// One copy between a host slice and a device slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyFragment {
    pub source: CopySlice,
    pub destination: CopySlice,
}
