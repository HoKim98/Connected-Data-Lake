//! Every constant this crate defines.

/// Rows of one record batch the Parquet reader decodes.
pub(crate) const BATCH_ROWS: usize = 8_192;

/// The minimum an imported snapshot carries.
pub(crate) const IMPORT_MINIMUM: i64 = 0;

/// The sequence an imported snapshot stands at.
pub(crate) const IMPORT_SEQUENCE: u64 = 0;
