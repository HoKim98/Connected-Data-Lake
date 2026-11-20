/// The digits of the metadata length, `%016x` of
/// `hack/controller/package-winget.sh`.
pub(super) const DIGITS: usize = 16;

/// The mark that ends the program of an installer.
pub(super) const MARK: &[u8] = b"DataPondPackage!";

/// The base of the metadata length.
pub(super) const RADIX: u32 = 16;

/// The bytes of the trailer: the metadata length and the mark.
pub(super) const TRAILER: u64 = 32;
