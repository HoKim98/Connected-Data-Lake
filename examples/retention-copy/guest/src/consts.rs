//! Every constant this crate defines.

/// Constants of the heterogeneous admission measurement.
pub(crate) mod admission {
    use crate::experiment::{Policy, Profile};

    /// Copying policies the admission measurement takes.
    pub(crate) const POLICIES: [Policy; 5] = [
        Policy::Zero,
        Policy::Eager,
        Policy::Smallest,
        Policy::Group,
        Policy::Headroom,
    ];

    /// Orders of small and large second views across one batch.
    pub(crate) const PROFILES: [Profile; 4] = [
        Profile::Ascending,
        Profile::Descending,
        Profile::Alternating,
        Profile::Shuffled,
    ];
}

/// Constants of the relational dataset measurement.
pub(crate) mod dataset {
    use crate::experiment::Policy;

    /// Copy reserve of the `ample` reserve mode.
    pub(crate) const AMPLE_RESERVE: usize = 8 * 1024 * 1024;

    /// Batches, in source blocks, the dataset measurement takes.
    pub(crate) const BATCHES: [usize; 2] = [32, 64];

    /// Bytes of one projected column value.
    pub(crate) const COLUMN: usize = 8;

    /// Bytes the three projected columns copy for one selected row.
    pub(crate) const COPY_PER_ROW: usize = 3 * COLUMN;

    /// Reserve modes of the dataset measurement.
    pub(crate) const MODES: [&str; 2] = ["exact", "ample"];

    /// Copying policies the dataset measurement takes.
    pub(crate) const POLICIES: [Policy; 4] =
        [Policy::Zero, Policy::Eager, Policy::Group, Policy::Headroom];

    /// Bytes of one left-relation record.
    pub(crate) const ROW: usize = 26;

    /// Records of one source block.
    pub(crate) const ROWS: usize = 2500;
}

/// Constants of the batch-stream measurement and the pool every measurement
/// shares.
pub(crate) mod experiment {
    use crate::experiment::Policy;

    /// Batches, in inputs, the stream measurements take.
    pub(crate) const BATCHES: [usize; 4] = [8, 16, 32, 64];

    /// Bytes of one input block.
    pub(crate) const BLOCK: usize = 1024;

    /// Blocks of one input buffer.
    pub(crate) const BLOCKS: usize = 64;

    /// Copy reserve of the batch-stream measurement.
    pub(crate) const COPY_RESERVE: usize = 1024 * 1024;

    /// Retained views of one input.
    pub(crate) const FANOUT: usize = 2;

    /// Period of the byte pattern the inputs carry.
    pub(crate) const PATTERN: usize = 251;

    /// Copying policies the batch-stream measurement takes.
    pub(crate) const POLICIES: [Policy; 4] =
        [Policy::Zero, Policy::Eager, Policy::Smallest, Policy::Group];

    /// Ring slots of the ePipe buffer pool.
    pub(crate) const QUEUE_SLOTS: usize = 16;

    /// Bytes of the source region the pool carves its slots from.
    pub(crate) const REGION_BYTES: usize = 2 * 1024 * 1024;

    /// Bytes of one pool slot, which is also the region alignment.
    pub(crate) const SLOT_BYTES: usize = 65536;

    /// Byte counts a second view takes; the first view spans one block.
    pub(crate) const VIEW_WIDTHS: [usize; 2] = [BLOCK, 8 * BLOCK];
}
