/// The start of the BEGIN line of a block.
pub(super) const BEGIN: &[u8] = b"-----BEGIN ";

/// The start of the END line of a block.
pub(super) const END: &[u8] = b"-----END ";

/// The end of a line of a PEM text.
pub(super) const NEWLINE: u8 = b'\n';
