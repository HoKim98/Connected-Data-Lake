/// The Carried Contents Limit: the count of bytes up to which a row carries
/// the contents of the file.
pub(super) const CARRIED_LIMIT: u64 = 4_096;

/// The count of random bytes of a batch token.
pub(super) const TOKEN: usize = 16;
