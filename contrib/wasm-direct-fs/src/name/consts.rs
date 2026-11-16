/// The segment of a single dot.
pub(super) const CURRENT: &str = ".";

/// The Name Limit: a name holds up to 4,096 bytes.
pub(super) const NAME_LIMIT: usize = 4_096;

/// The zero byte, outside every name segment.
pub(super) const NUL: char = '\0';

/// The segment of two dots.
pub(super) const PARENT: &str = "..";

/// The Name Segment Limit: each name segment holds up to 240 bytes.
pub(super) const SEGMENT_LIMIT: usize = 240;

/// The slash joining the name segments.
pub(super) const SEPARATOR: char = '/';
