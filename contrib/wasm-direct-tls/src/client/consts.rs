/// The content type of an alert record.
pub(super) const ALERT: u8 = 21;

/// The content type of an application data record.
pub(super) const APPLICATION_DATA: u8 = 23;

/// The handshake type of a Certificate.
pub(super) const CERTIFICATE: u8 = 11;

/// The handshake type of a CertificateRequest.
pub(super) const CERTIFICATE_REQUEST: u8 = 13;

/// The content type of a change_cipher_spec record.
pub(super) const CHANGE_CIPHER_SPEC: u8 = 20;

/// The label of the client application traffic secret.
pub(super) const CLIENT_APPLICATION: &[u8] = b"c ap traffic";

/// The label of the client handshake traffic secret.
pub(super) const CLIENT_HANDSHAKE: &[u8] = b"c hs traffic";

/// The description of a close_notify alert.
pub(super) const CLOSE_NOTIFY: u8 = 0;

/// The close_notify alert of the client: level warning, close_notify.
pub(super) const CLOSING: [u8; 2] = [1, CLOSE_NOTIFY];

/// The handshake type of an EncryptedExtensions.
pub(super) const ENCRYPTED_EXTENSIONS: u8 = 8;

/// The handshake type of a Finished.
pub(super) const FINISHED: u8 = 20;

/// The label of the Finished key of a traffic secret.
pub(super) const FINISHED_LABEL: &[u8] = b"finished";

/// The content type of a handshake record.
pub(super) const HANDSHAKE: u8 = 22;

/// The bytes of a handshake message header: its type and its length.
pub(super) const HANDSHAKE_HEADER: usize = 4;

/// The bytes of a record header: its type, its legacy version and its length.
pub(super) const HEADER: usize = 5;

/// The legacy record version of the record of a ClientHello.
pub(super) const LEGACY_RECORD: [u8; 2] = [0x03, 0x01];

/// The largest handshake message of a server: 64 KiB.
pub(super) const MESSAGE: usize = 65_536;

/// Two neighbor certificates of a chain: a certificate and its issuer.
pub(super) const PAIR: usize = 2;

/// The largest plaintext of one record, 2^14 bytes.
pub(super) const PLAINTEXT: usize = 16_384;

/// The largest body of one record, 2^14 + 256 bytes.
pub(super) const RECORD: usize = 16_640;

/// The scheme of the handshake signature of a server, rsa_pss_rsae_sha256.
pub(super) const RSA_PSS_RSAE_SHA256: [u8; 2] = [0x08, 0x04];

/// The bytes of a SHA-256 traffic secret and of a Finished key.
pub(super) const SECRET: usize = 32;

/// The label of the server application traffic secret.
pub(super) const SERVER_APPLICATION: &[u8] = b"s ap traffic";

/// The context string ahead of the handshake signature of a server.
pub(super) const SERVER_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";

/// The label of the server handshake traffic secret.
pub(super) const SERVER_HANDSHAKE: &[u8] = b"s hs traffic";

/// The handshake type of the signature of a server over its handshake.
pub(super) const SERVER_SIGNATURE: u8 = 15;

/// The octet repeated ahead of the handshake signature of a server.
pub(super) const SPACE: u8 = 0x20;

/// The count of the octets ahead of the handshake signature of a server.
pub(super) const SPACES: usize = 64;

/// The bytes of the length of a vector up to 2^8 - 1 bytes.
pub(super) const U8: usize = 1;

/// The bytes of the length of a vector up to 2^16 - 1 bytes.
pub(super) const U16: usize = 2;

/// The bytes of the length of a vector up to 2^24 - 1 bytes.
pub(super) const U24: usize = 3;
