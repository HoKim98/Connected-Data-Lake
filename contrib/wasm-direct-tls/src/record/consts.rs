/// The outer content type of every protected record, application_data.
pub(super) const APPLICATION_DATA: u8 = 23;

/// The bytes of a record header: its type, its legacy version and its length.
pub(super) const HEADER: usize = 5;

/// The bytes of an AES_128_GCM IV of TLS 1.3.
pub(super) const IV: usize = 12;

/// The label of the IV of a traffic secret.
pub(super) const IV_LABEL: &[u8] = b"iv";

/// The bytes of an AES_128_GCM key.
pub(super) const KEY: usize = 16;

/// The label of the key of a traffic secret.
pub(super) const KEY_LABEL: &[u8] = b"key";

/// The legacy record version of every protected record, TLS 1.2.
pub(super) const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// The bytes of a SHA-256 traffic secret.
pub(super) const SECRET: usize = 32;

/// The bytes of the content type closing a TLSInnerPlaintext.
pub(super) const TYPE: usize = 1;
