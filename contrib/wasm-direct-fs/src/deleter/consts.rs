/// The directory entry of a single dot.
pub(super) const CURRENT: &str = ".";

/// The dot opening the name of a staged directory.
pub(super) const DOT: char = '.';

/// The directory entry of two dots.
pub(super) const PARENT: &str = "..";

/// The slash joining the name segments, and joining a table directory and a
/// staged name.
pub(super) const SEPARATOR: char = '/';

/// The staged suffix of the name of a staged directory.
pub(super) const STAGED: &str = ".tmp";

/// The count of random bytes of a batch token.
pub(super) const TOKEN: usize = 16;
