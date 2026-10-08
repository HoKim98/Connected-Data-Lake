//! Every constant this crate defines.

/// Constants of [`crate::online`].
#[cfg(feature = "std")]
pub(crate) mod online {
    /// The label of the directory one run creates.
    pub(crate) const RUN_LABEL: &str = "online";

    /// The snapshot of the generated relations a disk source starts from.
    pub(crate) const INITIAL_SNAPSHOT: &str = "initial.pcd";

    /// The empty snapshot a disk replica starts from.
    pub(crate) const EMPTY_SNAPSHOT: &str = "empty.pcd";

    /// The directory of the source medium inside one session.
    pub(crate) const SOURCE: &str = "source";

    /// The directory of the replica medium inside one session.
    pub(crate) const REPLICA: &str = "replica";
}

/// Constants of [`crate::scenario`]: the query streams.
pub(crate) mod scenario {
    /// A rewritten left row whose identity plus query is a multiple of this
    /// carries a NULL key.
    pub(crate) const NULL_KEY_EVERY: u64 = 31;

    /// Rewritten left values cycle through this many integers, the range of
    /// the generated left values.
    pub(crate) const VALUE_MODULUS: u64 = 1000;

    /// The minimum one left row in ten reaches.
    pub(crate) const SELECTIVE_MINIMUM: i64 = 900;

    /// The minimum every left row reaches.
    pub(crate) const OPEN_MINIMUM: i64 = 0;

    /// The minimum past every left value.
    pub(crate) const EMPTY_MINIMUM: i64 = 1000;

    /// Queries of one burst phase.
    pub(crate) const BURST_PHASE: u64 = 6;

    /// Phases of one burst period: selective, open, empty, open.
    pub(crate) const BURST_PHASES: u64 = 4;

    /// The burst phase that reads the selective minimum.
    pub(crate) const BURST_SELECTIVE: u64 = 0;

    /// The burst phase that reads the empty minimum.
    pub(crate) const BURST_EMPTY: u64 = 2;

    /// One churn delta rewrites this fraction of the left rows.
    pub(crate) const CHURN_DIVISOR: u64 = 4;
}
