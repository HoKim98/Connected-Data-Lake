/// The mode of each directory the command makes, the mode of the parent
/// directories that wasm-direct-core makes for a new file.
pub(super) const MODE: u32 = 0o755;

/// The count of random bytes of a batch token.
pub(super) const TOKEN: usize = 16;
