/// The dot opening the name of a staged file.
pub(super) const DOT: char = '.';

/// The bytes that the volume reads as path syntax inside a segment.
pub(super) const RESERVED: &[char] = cfg_select! {
    windows => &[':', '\\'],
    _ => &[],
};

/// The slash joining the elements of a row path.
pub(super) const SEPARATOR: char = '/';

/// The staged suffix of the name of a staged file.
pub(super) const STAGED: &str = ".tmp";

/// The Parquet suffix of the name of a row file.
pub(super) const SUFFIX: &str = ".parquet";

/// The directory of the table area of a root.
pub(super) const TABLE: &str = "table";
