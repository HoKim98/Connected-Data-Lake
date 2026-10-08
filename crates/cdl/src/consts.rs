//! Every constant this crate defines.

/// The directory every table of the lake lives under.
pub(crate) const PREFIX: &str = "./data";

/// The table holding one bucket record per access key and bucket name.
pub(crate) const TABLE_BUCKETS: &str = "buckets";

/// The table holding one secret key per access key.
pub(crate) const TABLE_KMS: &str = "kms";

/// The table holding one object root per bucket key.
pub(crate) const TABLE_OBJECTS: &str = "objects";
