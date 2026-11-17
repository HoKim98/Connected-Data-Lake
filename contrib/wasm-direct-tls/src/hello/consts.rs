/// The cipher suite of every connection, TLS_AES_128_GCM_SHA256.
pub(super) const CIPHER_SUITE: [u8; 2] = [0x13, 0x01];

/// The handshake type of a ClientHello.
pub(super) const CLIENT_HELLO: u8 = 1;

/// The legacy compression methods of a ClientHello: one method, null.
pub(super) const COMPRESSION: [u8; 2] = [1, 0];

/// The host_name type of a ServerName.
pub(super) const HOST_NAME: u8 = 0;

/// The extension type of key_share.
pub(super) const KEY_SHARE: [u8; 2] = [0x00, 0x33];

/// The legacy version of a ClientHello and a ServerHello, TLS 1.2.
pub(super) const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// The legacy compression method of a ServerHello, null.
pub(super) const NULL: [u8; 1] = [0];

/// The bytes of the random of a ClientHello and a ServerHello.
pub(super) const RANDOM: usize = 32;

/// The signature schemes of a ClientHello: rsa_pss_rsae_sha256 for the
/// handshake signature of the server and rsa_pkcs1_sha256 for the
/// certificates.
pub(super) const SCHEMES: [u8; 4] = [0x08, 0x04, 0x04, 0x01];

/// The extension type of server_name.
pub(super) const SERVER_NAME: [u8; 2] = [0x00, 0x00];

/// The handshake type of a ServerHello.
pub(super) const SERVER_HELLO: u8 = 2;

/// The extension type of signature_algorithms.
pub(super) const SIGNATURE_ALGORITHMS: [u8; 2] = [0x00, 0x0d];

/// The extension type of supported_groups.
pub(super) const SUPPORTED_GROUPS: [u8; 2] = [0x00, 0x0a];

/// The extension type of supported_versions.
pub(super) const SUPPORTED_VERSIONS: [u8; 2] = [0x00, 0x2b];

/// The protocol version of every connection, TLS 1.3.
pub(super) const TLS13: [u8; 2] = [0x03, 0x04];

/// The bytes of a one-byte field and of the length of a vector up to
/// 2^8 - 1 bytes.
pub(super) const U8: usize = 1;

/// The bytes of a two-byte field and of the length of a vector up to
/// 2^16 - 1 bytes.
pub(super) const U16: usize = 2;

/// The bytes of the length of a vector up to 2^24 - 1 bytes.
pub(super) const U24: usize = 3;

/// The named group of every key share, x25519.
pub(super) const X25519_GROUP: [u8; 2] = [0x00, 0x1d];
