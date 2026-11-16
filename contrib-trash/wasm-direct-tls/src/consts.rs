//! Every constant this crate defines.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const SHUT_RDWR: i32 = 2;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const _: () = const {
    assert!(SHUT_RDWR == ::libc::SHUT_RDWR);
};

pub(crate) mod client {
    // 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
    // 를 실제로 다운로드하게 하고"
    pub(crate) const TEMPORARY_REDIRECT: u16 = 307;
    pub(crate) const DOWNLOAD_METHODS: [&str; 2] = ["GET", "HEAD"];
    pub(crate) const LOCATION: &str = "Location";

    /// The default https port.
    pub(crate) const PORT: u16 = 443;

    /// Request bytes sent between two checks of the halt.
    pub(crate) const HALT_SLICE: usize = 1 << 20;

    /// The plaintext HTTP port.
    pub(crate) const PLAIN_PORT: u16 = 80;

    /// The most bytes one receive of a plaintext HTTP answer takes.
    pub(crate) const PLAIN_READ: u64 = 1 << 16;

    pub(crate) mod meter {
        /// The longest head the meter gathers, the head bound of the framing
        /// decoder.
        pub(crate) const HEAD_MAX: usize = 64 << 10;

        /// The most bytes of one chunk size line the meter keeps; the size
        /// digits and the extension separator lead the line.
        pub(crate) const LINE_MAX: usize = 1 << 12;
    }
}

pub(crate) mod dns {
    /// The resolver configuration read by every query.
    pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

    /// The resolver port.
    pub(crate) const PORT: u16 = 53;
}

pub(crate) mod handshake {
    /// The trust bundle the checker anchors paths in.
    pub(crate) const TRUST_BUNDLE: &str = cfg_select! {
        target_os = "macos" => "/etc/ssl/cert.pem",
        _ => "/etc/ssl/certs/ca-certificates.crt",
    };

    /// The AES-GCM cipher suite the client offers.
    pub(crate) const AES_128_GCM: u16 = 0x1301;

    /// The ChaCha20-Poly1305 cipher suite the client offers.
    pub(crate) const CHACHA20_POLY1305: u16 = 0x1303;

    /// The TLS 1.2 ECDHE suite over an ECDSA certificate the client offers.
    pub(crate) const ECDHE_ECDSA_AES_128_GCM: u16 = 0xc02b;

    /// The TLS 1.2 ECDHE suite over an RSA certificate the client offers.
    pub(crate) const ECDHE_RSA_AES_128_GCM: u16 = 0xc02f;

    /// The group whose public value the first ClientHello carries.
    pub(crate) const X25519: u16 = 0x001d;

    /// The additional group available after a HelloRetryRequest.
    pub(crate) const SECP256R1: u16 = 0x0017;

    /// The handshake message type of a `ClientHello`.
    pub(crate) const CLIENT_HELLO: u8 = 1;

    /// The handshake message type of a `ServerHello`.
    pub(crate) const SERVER_HELLO: u8 = 2;

    /// The handshake message type of an `EncryptedExtensions`.
    pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;

    /// The handshake message type of a `Certificate`.
    pub(crate) const CERTIFICATE: u8 = 11;

    /// The handshake message type of a `CertificateRequest`.
    pub(crate) const CERTIFICATE_REQUEST: u8 = 13;

    /// The handshake message type of a `CertificateSignature`.
    pub(crate) const CERTIFICATE_SIGNATURE: u8 = 15;

    /// The handshake message type of a `Finished`.
    pub(crate) const FINISHED: u8 = 20;

    /// The handshake message type of a `KeyUpdate`.
    pub(crate) const KEY_UPDATE: u8 = 24;

    /// The random a `HelloRetryRequest` carries in place of a server random.
    pub(crate) const RETRY_REQUEST: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
        0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    ];

    /// The tails a TLS 1.3 server writes into the last eight bytes of its
    /// random when it negotiates TLS 1.1 or below, and TLS 1.2.
    pub(crate) const DOWNGRADES: [&[u8]; 2] = [b"DOWNGRD\x00", b"DOWNGRD\x01"];

    /// The prefix a `CertificateSignature` signature covers.
    pub(crate) const SIGNATURE_CONTEXT: &[u8] =
        b"TLS 1.3, server CertificateVerify";

    /// The client CertificateSignature context mandated by TLS 1.3.
    pub(crate) const CLIENT_SIGNATURE_CONTEXT: &[u8] =
        b"TLS 1.3, client CertificateVerify";
}

pub(crate) mod identity {
    /// The PEM lines around one PKCS#8 private key.
    pub(crate) const PKCS8_BEGIN: &[u8] = b"-----BEGIN PRIVATE KEY-----";
    pub(crate) const PKCS8_END: &[u8] = b"-----END PRIVATE KEY-----";

    /// The PEM lines around one SEC1 EC private key.
    pub(crate) const EC_KEY_BEGIN: &[u8] = b"-----BEGIN EC PRIVATE KEY-----";
    pub(crate) const EC_KEY_END: &[u8] = b"-----END EC PRIVATE KEY-----";

    /// The PEM lines around one PKCS#1 RSA private key.
    pub(crate) const RSA_KEY_BEGIN: &[u8] = b"-----BEGIN RSA PRIVATE KEY-----";
    pub(crate) const RSA_KEY_END: &[u8] = b"-----END RSA PRIVATE KEY-----";
}

pub(crate) mod record {
    /// The record content type of a handshake message.
    pub const HANDSHAKE: u8 = 22;

    /// The record content type of application data.
    pub const APPLICATION: u8 = 23;

    /// The record content type of an alert.
    pub const ALERT: u8 = 21;

    /// The record content type of the compatibility change cipher spec.
    pub const CHANGE_CIPHER_SPEC: u8 = 20;

    /// The longest plaintext a record carries.
    pub const PLAINTEXT_MAX: usize = 16384;

    /// The length of either record algorithm's authentication tag.
    pub(crate) const TAG_LEN: usize = 16;
}

pub(crate) mod schedule {
    use crate::schedule::Sum;

    /// The length of every secret the schedule derives.
    pub const SUM_LEN: usize = 32;

    /// The length of a record nonce.
    pub const IV_LEN: usize = 12;

    /// The all zero secret the schedule starts from.
    pub const ZERO: Sum = [0; SUM_LEN];
}

pub(crate) mod scheme {
    /// The TLS signature scheme `rsa_pkcs1_sha256`.
    pub(crate) const RSA_PKCS1_SHA256: u16 = 0x0401;
    /// The TLS signature scheme `ecdsa_secp256r1_sha256`.
    pub(crate) const ECDSA_P256_SHA256: u16 = 0x0403;
    /// The TLS signature scheme `rsa_pkcs1_sha384`.
    pub(crate) const RSA_PKCS1_SHA384: u16 = 0x0501;
    /// The TLS signature scheme `ecdsa_secp384r1_sha384`.
    pub(crate) const ECDSA_P384_SHA384: u16 = 0x0503;
    /// The TLS signature scheme `ecdsa_secp521r1_sha512`.
    pub(crate) const ECDSA_P521_SHA512: u16 = 0x0603;
    /// The TLS signature scheme `rsa_pkcs1_sha512`.
    pub(crate) const RSA_PKCS1_SHA512: u16 = 0x0601;
    /// The TLS signature scheme `rsa_pss_rsae_sha256`, the one an
    /// rsaEncryption client certificate signs TLS 1.3 handshakes with.
    pub(crate) const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    /// The TLS signature scheme `rsa_pss_rsae_sha384`.
    pub(crate) const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    /// The TLS signature scheme `rsa_pss_rsae_sha512`.
    pub(crate) const RSA_PSS_RSAE_SHA512: u16 = 0x0806;

    /// The signature schemes the `ClientHello` offers, in preference order.
    pub(crate) const OFFERED: [u16; 8] = [
        ECDSA_P256_SHA256,
        ECDSA_P384_SHA384,
        RSA_PSS_RSAE_SHA256,
        RSA_PSS_RSAE_SHA384,
        RSA_PSS_RSAE_SHA512,
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
    ];
}

pub(crate) mod websocket {
    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은 컨테이너 재시작 시
    // 휘발되도록 보장되어야 한다."
    pub(crate) const CLOSE: u8 = 8;
    pub(crate) const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    pub(crate) const MAX_MESSAGE: usize = 8 << 20;
    pub(crate) const READ_SIZE: u64 = 16 << 10;
    pub(crate) const KEY_UPDATE: &[u8] = &[24, 0, 0, 1, 0];
    pub(crate) const NO_RENEGOTIATION: &[u8] = &[1, 100];
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) const REQUESTS: i32 = 32;
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) const REPLIES: i32 = 1;
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) const COMPLETION_END_BYTES: u64 = 1;
}

#[cfg(feature = "works")]
pub(crate) mod works {
    /// The most bytes one read of standard input takes.
    pub(crate) const CHUNK: u64 = 1 << 16;
}

pub(crate) mod x509 {
    /// The longest trust path the checker walks.
    pub(crate) const DEPTH_MAX: usize = 8;

    /// The RSA modulus sizes a signature key takes, in bits.
    pub(crate) const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=8192;

    /// The PEM lines around one certificate.
    pub(crate) const CERTIFICATE_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    pub(crate) const CERTIFICATE_END: &[u8] = b"-----END CERTIFICATE-----";
}

pub(crate) mod x25519 {
    use crate::x25519::Element;

    /// The low 51 bits one limb of a field element holds.
    pub(crate) const MASK: u64 = (1 << 51) - 1;

    /// The field element zero.
    pub(crate) const ZERO: Element = [0; 5];

    /// The field element one.
    pub(crate) const ONE: Element = [1, 0, 0, 0, 0];

    /// The length of a scalar and of a u-coordinate.
    pub const LEN: usize = 32;

    /// The u-coordinate of the curve's base point.
    pub(crate) const BASE: [u8; LEN] = {
        let mut base = [0; LEN];
        base[0] = 9;
        base
    };
}
