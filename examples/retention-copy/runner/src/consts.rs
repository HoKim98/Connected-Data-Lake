//! Every constant this crate defines.

/// Constants of the heterogeneous admission measurement.
pub mod admission {
    use crate::admission::Profile;

    /// Batches, in inputs, the admission measurement takes.
    pub const BATCHES: [usize; 2] = [32, 64];

    /// Copying policies the measurement rotates unless `--policies` names
    /// others.
    pub const POLICIES: &str = "zero,eager,smallest,group,headroom";

    /// Orders of small and large second views across one batch.
    pub const PROFILES: [Profile; 4] = [
        Profile::Ascending,
        Profile::Descending,
        Profile::Alternating,
        Profile::Shuffled,
    ];

    /// Repetitions of every measurement unless `--repetitions` names another
    /// count.
    pub const REPETITIONS: usize = 10;
}

/// Constants of the relational dataset measurement.
pub mod dataset {
    /// Batches, in source blocks, the dataset measurement takes.
    pub const BATCHES: [usize; 2] = [32, 64];

    /// The name the left-relation records take inside the wasm-direct-fs
    /// root of the output root.
    pub const INPUT: &str = "left.rows";

    /// Price thresholds, in decimal coefficients at scale two, the dataset
    /// measurement filters by.
    pub const MINIMUMS: [u32; 2] = [4_000_000, 6_000_000];

    /// Reserve modes of the dataset measurement.
    pub const MODES: [&str; 2] = ["exact", "ample"];

    /// Copying policies the dataset measurement rotates.
    pub const POLICIES: [&str; 4] = ["zero", "eager", "headroom", "group"];

    /// Repetitions of every measurement unless `--repetitions` names another
    /// count.
    pub const REPETITIONS: usize = 3;
}

/// Constants of the batch-stream measurement and the stream every view
/// measurement shares.
pub mod experiment {
    /// Batches, in inputs, the batch-stream measurement takes.
    pub const BATCHES: [usize; 4] = [8, 16, 32, 64];

    /// Inputs of one stream unless `--frames` names another count.
    pub const FRAMES: usize = 1024;

    /// Copying policies the batch-stream measurement rotates.
    pub const POLICIES: [&str; 4] = ["zero", "eager", "smallest", "group"];

    /// Repetitions of every measurement unless `--repetitions` names another
    /// count.
    pub const REPETITIONS: usize = 5;

    /// Bytes of the second view the batch-stream measurement takes.
    pub const VIEWS: [usize; 2] = [1024, 8192];
}
