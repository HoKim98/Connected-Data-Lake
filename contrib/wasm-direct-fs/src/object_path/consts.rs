/// The count of hexadecimal digits of an object key.
pub(super) const DIGITS: usize = 64;

/// The dot opening the name of a staged file.
pub(super) const DOT: char = '.';

/// The directory of the object area of a root.
pub(super) const OBJECTS: &str = "objects";

/// The slash joining the elements of an object path.
pub(super) const SEPARATOR: char = '/';

/// The count of digits of the shard directory: the first two digits of the
/// object key.
pub(super) const SHARD: usize = 2;

/// The staged suffix of the name of a staged file.
pub(super) const STAGED: &str = ".tmp";
