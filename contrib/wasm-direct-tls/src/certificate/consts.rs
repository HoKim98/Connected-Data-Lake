use core::ops::RangeInclusive;

use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1,
    ECDSA_P384_SHA384_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
};

use super::{Kind, Verification};

/// The signature kinds ring verifies, each the object identifier of the
/// signature algorithm of a certificate, the key kind of its issuer and the
/// verification of ring: PKCS #1 v1.5 RSA with SHA-256, SHA-384 and SHA-512
/// (RFC 4055 clause 5), ECDSA with SHA-256 and SHA-384 (RFC 5758 clause
/// 3.2) and Ed25519 (RFC 8410 clause 3).
pub(super) const ALGORITHMS: [(&[u8], Kind, Verification); 8] = [
    (SHA256_WITH_RSA, Kind::Rsa, &RSA_PKCS1_2048_8192_SHA256),
    (SHA384_WITH_RSA, Kind::Rsa, &RSA_PKCS1_2048_8192_SHA384),
    (SHA512_WITH_RSA, Kind::Rsa, &RSA_PKCS1_2048_8192_SHA512),
    (ECDSA_WITH_SHA256, Kind::P256, &ECDSA_P256_SHA256_ASN1),
    (ECDSA_WITH_SHA384, Kind::P256, &ECDSA_P256_SHA384_ASN1),
    (ECDSA_WITH_SHA256, Kind::P384, &ECDSA_P384_SHA256_ASN1),
    (ECDSA_WITH_SHA384, Kind::P384, &ECDSA_P384_SHA384_ASN1),
    (ID_ED25519, Kind::Ed25519, &ED25519),
];

/// The object identifier of the basic constraints extension, 2.5.29.19.
pub(super) const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// The DER tag of a BIT STRING.
pub(super) const BIT_STRING: u8 = 0x03;

/// The DER tag of a BOOLEAN.
pub(super) const BOOLEAN: u8 = 0x01;

/// The tag of the dNSName choice of a GeneralName, `[2] IMPLICIT IA5String`.
pub(super) const DNS_NAME: u8 = 0x82;

/// The object identifier of ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
pub(super) const ECDSA_WITH_SHA256: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// The object identifier of ecdsa-with-SHA384, 1.2.840.10045.4.3.3.
pub(super) const ECDSA_WITH_SHA384: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// The object identifier of id-ecPublicKey, 1.2.840.10045.2.1.
pub(super) const EC_PUBLIC_KEY: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// The tag of the extensions of a TBSCertificate, `[3] EXPLICIT`.
pub(super) const EXTENSIONS: u8 = 0xa3;

/// The object identifier of id-Ed25519, 1.3.101.112, the key and the
/// signature algorithm of Ed25519 (RFC 8410 clause 3).
pub(super) const ID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// The DER tag of an INTEGER.
pub(super) const INTEGER: u8 = 0x02;

/// The tag of the issuerUniqueID of a TBSCertificate, `[1] IMPLICIT`.
pub(super) const ISSUER_ID: u8 = 0x81;

/// The key kinds ring verifies, each the object identifier of the algorithm
/// of a subject public key, the named curve of its parameters (empty for a
/// key without one) and its kind: rsaEncryption and id-RSASSA-PSS (RFC 4055
/// clause 1.2), id-ecPublicKey on P-256 and P-384 (RFC 5480 clause 2.1.1.1)
/// and id-Ed25519.
pub(super) const KEYS: [(&[u8], &[u8], Kind); 5] = [
    (RSA_ENCRYPTION, &[], Kind::Rsa),
    (RSASSA_PSS, &[], Kind::Rsa),
    (EC_PUBLIC_KEY, P256, Kind::P256),
    (EC_PUBLIC_KEY, P384, Kind::P384),
    (ID_ED25519, &[], Kind::Ed25519),
];

/// The tags of the nine choices of a GeneralName (RFC 5280 clause 4.2.1.6).
pub(super) const NAME_TAGS: [u8; 9] =
    [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88];

/// The DER tag of an OCTET STRING.
pub(super) const OCTET_STRING: u8 = 0x04;

/// The DER tag of an OBJECT IDENTIFIER.
pub(super) const OID: u8 = 0x06;

/// The object identifier of the named curve secp256r1, 1.2.840.10045.3.1.7.
pub(super) const P256: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The object identifier of the named curve secp384r1, 1.3.132.0.34.
pub(super) const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// The object identifier of id-RSASSA-PSS, 1.2.840.113549.1.1.10.
pub(super) const RSASSA_PSS: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// The bytes of an RSA modulus ring verifies, 2048 to 8192 bits.
pub(super) const RSA_BYTES: RangeInclusive<usize> = 256..=1024;

/// The object identifier of rsaEncryption, 1.2.840.113549.1.1.1.
pub(super) const RSA_ENCRYPTION: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// The DER tag of a SEQUENCE.
pub(super) const SEQUENCE: u8 = 0x30;

/// The object identifier of sha256WithRSAEncryption, 1.2.840.113549.1.1.11.
pub(super) const SHA256_WITH_RSA: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

/// The object identifier of sha384WithRSAEncryption, 1.2.840.113549.1.1.12.
pub(super) const SHA384_WITH_RSA: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];

/// The object identifier of sha512WithRSAEncryption, 1.2.840.113549.1.1.13.
pub(super) const SHA512_WITH_RSA: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

/// The object identifier of the subject alternative name extension,
/// 2.5.29.17.
pub(super) const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// The tag of the subjectUniqueID of a TBSCertificate, `[2] IMPLICIT`.
pub(super) const SUBJECT_ID: u8 = 0x82;

/// The DER contents of the BOOLEAN TRUE.
pub(super) const TRUE: u8 = 0xff;

/// The first byte of the contents of a BIT STRING of whole bytes: zero
/// unused bits.
pub(super) const UNUSED_BITS: u8 = 0x00;

/// The tag of the version of a TBSCertificate, `[0] EXPLICIT`.
pub(super) const VERSION: u8 = 0xa0;
