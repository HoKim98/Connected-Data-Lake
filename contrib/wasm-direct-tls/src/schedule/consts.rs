/// The label of the derived secret between two stages.
pub(super) const DERIVED: &[u8] = b"derived";

/// The prefix of every label of an HkdfLabel.
pub(super) const PREFIX: &[u8] = b"tls13 ";

/// The bytes of a SHA-256 secret.
pub(super) const SECRET: usize = 32;
