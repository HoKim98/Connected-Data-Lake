//! Every constant this crate defines.

/// Rows of one record batch the Parquet reader decodes.
pub(crate) const BATCH_ROWS: usize = 8192;
