//! Tensor placement types shared by the compiler and the resident loader:
//! where a tensor's bytes sit in a stage's memory blocks, how a strided host
//! range maps onto per-chip device ranges, and the tags that pair the axes of
//! the two sides.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTensorBinding {
    pub tensor_index: u64,
    pub block_index: u64,
    pub offset: u64,
    pub size_in_bytes: u64,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedAxis {
    pub tag: AxisTag,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StridedAxis {
    pub tag: AxisTag,
    pub size: u64,
    pub stride: u64,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopySlice {
    pub axes: Vec<StridedAxis>,
    pub base: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyFragment {
    pub source: CopySlice,
    pub destination: CopySlice,
}
