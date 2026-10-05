//! DER certificate parsing and trust path inspection.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::{BigUint, Pkcs1v15Sign, Pss, RsaPublicKey, traits::SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

/// The longest trust path the checker walks.
const DEPTH_MAX: usize = 8;

/// The RSA modulus sizes a signature key takes, in bits.
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=8192;

/// A DER reader over one definite length encoding.
struct Der<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Der<'a> {
    /// Opens a reader over a whole encoding.
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Returns `true` when the reader stands at the end.
    const fn is_empty(&self) -> bool {
        self.offset >= self.bytes.len()
    }

    /// Returns the tag of the next value and leaves the value in place.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    /// Reads the next value and returns its tag, contents and whole encoding.
    fn read(&mut self) -> Result<(u8, &'a [u8], &'a [u8])> {
        let start = self.offset;
        let tag =
            self.bytes.get(start).copied().ok_or_else(|| {
                error!(InvalidData, "the encoding ended early")
            })?;
        let first = *self
            .bytes
            .get(start + 1)
            .ok_or_else(|| error!(InvalidData, "the encoding has no length"))?;
        let (length, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                bail!(InvalidData, "the encoding has an unusable length");
            }
            let digits = self
                .bytes
                .get(start + 2..start + 2 + count)
                .ok_or_else(|| error!(InvalidData, "the length is cut off"))?;
            let mut length = 0_usize;
            for digit in digits {
                length = (length << 8) | usize::from(*digit);
            }
            (length, 2 + count)
        };
        let end = start
            .checked_add(header)
            .and_then(|offset| offset.checked_add(length))
            .ok_or_else(|| error!(InvalidData, "the length overflows"))?;
        let whole = self
            .bytes
            .get(start..end)
            .ok_or_else(|| error!(InvalidData, "the value is truncated"))?;
        self.offset = end;
        Ok((tag, &whole[header..], whole))
    }

    /// Reads the next value and requires the tag.
    fn expect(&mut self, tag: u8) -> Result<(&'a [u8], &'a [u8])> {
        let (found, contents, whole) = self.read()?;
        if found != tag {
            bail!(InvalidData, "expected tag {tag:#04x}, found {found:#04x}");
        }
        Ok((contents, whole))
    }
}

/// The public key algorithm of a certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// An RSA key.
    Rsa,
    /// An ECDSA key on P-256.
    P256,
    /// An ECDSA key on P-384.
    P384,
}

/// The checksum and padding a signature uses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    /// RSA PKCS#1 v1.5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSA-PSS with SHA-256.
    RsaPssSha256,
    /// RSA-PSS with SHA-384.
    RsaPssSha384,
    /// RSA-PSS with SHA-512.
    RsaPssSha512,
    /// ECDSA with SHA-256.
    EcdsaSha256,
    /// ECDSA with SHA-384.
    EcdsaSha384,
}

/// A parsed certificate borrowing its encoding.
pub struct Certificate<'a> {
    /// The whole `TBSCertificate` encoding the signature covers.
    tbs: &'a [u8],
    /// The whole issuer `Name` encoding.
    issuer: &'a [u8],
    /// The whole subject `Name` encoding.
    subject: &'a [u8],
    /// The start of the validity period in seconds.
    not_before: i64,
    /// The end of the validity period in seconds.
    not_after: i64,
    /// The public key algorithm, when the checker knows it.
    key_kind: Option<KeyKind>,
    /// The public key: a PKCS#1 `RSAPublicKey` or a SEC1 point.
    key: &'a [u8],
    /// The algorithm of the signature over `tbs`, when the checker knows it.
    signature_kind: Option<SignatureKind>,
    /// The signature over `tbs`.
    signature: &'a [u8],
    /// Whether the basic constraints name a certificate authority.
    is_authority: bool,
    /// The longest path the basic constraints allow below this certificate.
    path_len: Option<usize>,
    /// The `GeneralNames` of the subject alternative name extension.
    names: &'a [u8],
    /// Whether the extended key usage allows server authentication.
    serves: bool,
    /// Whether the extended key usage allows client authentication.
    authenticates_clients: bool,
}

/// Reads the object identifier and parameters of an algorithm identifier.
fn algorithm<'a>(contents: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
    let mut reader = Der::new(contents);
    let (oid, _) = reader.expect(0x06)?;
    let parameters = if reader.is_empty() {
        &contents[..0]
    } else {
        reader.read()?.2
    };
    Ok((oid, parameters))
}

/// Reads two decimal digits.
fn digits(bytes: &[u8], offset: usize) -> Result<i64> {
    let pair = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| error!(InvalidData, "the time is truncated"))?;
    if !pair.iter().all(u8::is_ascii_digit) {
        bail!(InvalidData, "the time is not decimal");
    }
    Ok(i64::from(pair[0] - b'0') * 10 + i64::from(pair[1] - b'0'))
}

/// Converts a civil date to days since the epoch.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // NOTE: The shift moves the leap day to the end of a March based year, so
    // the day count stays a plain polynomial.
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Reads a `UTCTime` or a `GeneralizedTime` as seconds since the epoch.
fn time(tag: u8, bytes: &[u8]) -> Result<i64> {
    let (year, rest) = match tag {
        0x17 => {
            let value = digits(bytes, 0)?;
            (
                if value < 50 {
                    2000 + value
                } else {
                    1900 + value
                },
                2,
            )
        }
        0x18 => (digits(bytes, 0)? * 100 + digits(bytes, 2)?, 4),
        _ => bail!(InvalidData, "the validity has an unusable type"),
    };
    let month = digits(bytes, rest)?;
    let day = digits(bytes, rest + 2)?;
    let hour = digits(bytes, rest + 4)?;
    let minute = digits(bytes, rest + 6)?;
    let second = digits(bytes, rest + 8)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        bail!(InvalidData, "the validity names no date");
    }
    Ok(days_from_civil(year, month, day) * 86_400
        + hour * 3_600
        + minute * 60
        + second)
}

impl<'a> Certificate<'a> {
    /// Parses one DER certificate.
    ///
    /// An unknown algorithm stays `None` in place of a refusal: a trust
    /// anchor serves through its name and its key, and the path walk leaves
    /// the anchor's own signature aside.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let (body, _) = Der::new(bytes).expect(0x30)?;
        let mut outer = Der::new(body);
        let (tbs_body, tbs) = outer.expect(0x30)?;
        let (algorithm_body, _) = outer.expect(0x30)?;
        let (signature, _) = outer.expect(0x03)?;
        let signature = signature
            .split_first()
            .filter(|(unused, _)| **unused == 0)
            .ok_or_else(|| error!(InvalidData, "the signature is padded"))?
            .1;
        let (oid, parameters) = algorithm(algorithm_body)?;
        let signature_kind = signature_kind(oid, parameters).ok();

        let mut reader = Der::new(tbs_body);
        if reader.peek() == Some(0xa0) {
            reader.read()?;
        }
        reader.expect(0x02)?;
        reader.expect(0x30)?;
        let (_, issuer) = reader.expect(0x30)?;
        let (validity, _) = reader.expect(0x30)?;
        let (_, subject) = reader.expect(0x30)?;
        let (key_info, _) = reader.expect(0x30)?;

        let mut validity = Der::new(validity);
        let (tag, contents, _) = validity.read()?;
        let not_before = time(tag, contents)?;
        let (tag, contents, _) = validity.read()?;
        let not_after = time(tag, contents)?;

        let mut key_info = Der::new(key_info);
        let (key_algorithm, _) = key_info.expect(0x30)?;
        let (key, _) = key_info.expect(0x03)?;
        let key = key
            .split_first()
            .filter(|(unused, _)| **unused == 0)
            .ok_or_else(|| error!(InvalidData, "the public key is padded"))?
            .1;
        let (oid, parameters) = algorithm(key_algorithm)?;
        let key_kind = key_kind(oid, parameters).ok();

        let mut certificate = Self {
            tbs,
            issuer,
            subject,
            not_before,
            not_after,
            key_kind,
            key,
            signature_kind,
            signature,
            is_authority: false,
            path_len: None,
            names: &bytes[..0],
            serves: true,
            authenticates_clients: true,
        };
        while !reader.is_empty() {
            let (tag, contents, _) = reader.read()?;
            if tag == 0xa3 {
                certificate.read_extensions(contents)?;
            }
        }
        Ok(certificate)
    }

    /// Reads the extensions the checker acts on.
    fn read_extensions(&mut self, contents: &'a [u8]) -> Result<()> {
        let (list, _) = Der::new(contents).expect(0x30)?;
        let mut list = Der::new(list);
        while !list.is_empty() {
            let (extension, _) = list.expect(0x30)?;
            let mut extension = Der::new(extension);
            let (oid, _) = extension.expect(0x06)?;
            if extension.peek() == Some(0x01) {
                extension.read()?;
            }
            let (value, _) = extension.expect(0x04)?;
            match oid {
                // id-ce-basicConstraints
                [0x55, 0x1d, 0x13] => {
                    let (body, _) = Der::new(value).expect(0x30)?;
                    let mut body = Der::new(body);
                    if body.peek() == Some(0x01) {
                        let (flag, _) = body.expect(0x01)?;
                        self.is_authority =
                            flag.first().is_some_and(|byte| *byte != 0);
                    }
                    if body.peek() == Some(0x02) {
                        let (length, _) = body.expect(0x02)?;
                        let mut limit = 0_usize;
                        for digit in length {
                            limit = (limit << 8) | usize::from(*digit);
                        }
                        self.path_len = Some(limit);
                    }
                }
                // id-ce-subjectAltName
                [0x55, 0x1d, 0x11] => {
                    let (names, _) = Der::new(value).expect(0x30)?;
                    self.names = names;
                }
                // id-ce-extKeyUsage
                [0x55, 0x1d, 0x25] => {
                    let (usages, _) = Der::new(value).expect(0x30)?;
                    let mut usages = Der::new(usages);
                    self.serves = false;
                    self.authenticates_clients = false;
                    while !usages.is_empty() {
                        let (usage, _) = usages.expect(0x06)?;
                        // id-kp-serverAuth or anyExtendedKeyUsage
                        if usage
                            == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
                            || usage == [0x55, 0x1d, 0x25, 0x00]
                        {
                            self.serves = true;
                        }
                        // id-kp-clientAuth or anyExtendedKeyUsage
                        if usage
                            == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
                            || usage == [0x55, 0x1d, 0x25, 0x00]
                        {
                            self.authenticates_clients = true;
                        }
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }

    /// Returns `true` when the subject alternative names cover the host name.
    fn covers(&self, host: &str) -> Result<bool> {
        let address = host.parse::<Ipv4Addr>().ok();
        let mut names = Der::new(self.names);
        while !names.is_empty() {
            let (tag, contents, _) = names.read()?;
            match (tag, address) {
                (0x87, Some(address)) if contents == address.octets() => {
                    return Ok(true);
                }
                (0x82, None)
                    if str::from_utf8(contents)
                        .is_ok_and(|name| matches(name, host)) =>
                {
                    return Ok(true);
                }
                _ => (),
            }
        }
        Ok(false)
    }

    /// Checks a signature of this certificate's key over a message.
    pub fn check_signature(
        &self,
        kind: SignatureKind,
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let key_kind = self.key_kind.ok_or_else(|| {
            error!(Unsupported, "the key algorithm is unknown")
        })?;
        let key = self.key;
        let accepted = match (key_kind, kind) {
            (KeyKind::Rsa, SignatureKind::RsaPkcs1Sha256) => rsa_accepts(
                key,
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            ),
            (KeyKind::Rsa, SignatureKind::RsaPkcs1Sha384) => rsa_accepts(
                key,
                Pkcs1v15Sign::new::<Sha384>(),
                &Sha384::digest(message),
                signature,
            ),
            (KeyKind::Rsa, SignatureKind::RsaPkcs1Sha512) => rsa_accepts(
                key,
                Pkcs1v15Sign::new::<Sha512>(),
                &Sha512::digest(message),
                signature,
            ),
            (KeyKind::Rsa, SignatureKind::RsaPssSha256) => rsa_accepts(
                key,
                Pss::new::<Sha256>(),
                &Sha256::digest(message),
                signature,
            ),
            (KeyKind::Rsa, SignatureKind::RsaPssSha384) => rsa_accepts(
                key,
                Pss::new::<Sha384>(),
                &Sha384::digest(message),
                signature,
            ),
            (KeyKind::Rsa, SignatureKind::RsaPssSha512) => rsa_accepts(
                key,
                Pss::new::<Sha512>(),
                &Sha512::digest(message),
                signature,
            ),
            (KeyKind::P256, SignatureKind::EcdsaSha256) => {
                p256_accepts(key, &Sha256::digest(message), signature)
            }
            (KeyKind::P256, SignatureKind::EcdsaSha384) => {
                p256_accepts(key, &Sha384::digest(message), signature)
            }
            (KeyKind::P384, SignatureKind::EcdsaSha256) => {
                p384_accepts(key, &Sha256::digest(message), signature)
            }
            (KeyKind::P384, SignatureKind::EcdsaSha384) => {
                p384_accepts(key, &Sha384::digest(message), signature)
            }
            _ => bail!(PermissionDenied, "the key and the signature disagree"),
        };
        if !accepted {
            bail!(PermissionDenied, "a signature is invalid");
        }
        Ok(())
    }

    /// Returns the PKCS#1 public key of an RSA client certificate.
    pub fn rsa_public_key(&self) -> Result<&'a [u8]> {
        if self.key_kind != Some(KeyKind::Rsa) {
            bail!(Unsupported, "the client certificate is not RSA");
        }
        Ok(self.key)
    }

    /// Returns the TLS scheme and SEC1 point of an EC client certificate.
    pub fn ec_public_key(&self) -> Option<(u16, &'a [u8])> {
        match self.key_kind {
            Some(KeyKind::P256) => Some((0x0403, self.key)),
            Some(KeyKind::P384) => Some((0x0503, self.key)),
            _ => None,
        }
    }

    /// Returns whether a leaf's extended key usage permits client auth.
    pub fn permits_client_auth(&self) -> bool {
        self.authenticates_clients
    }
}

/// Returns `true` when an RSA signature over the message sum holds.
///
/// `key` is a PKCS#1 `RSAPublicKey`; the modulus spans 2048 to 8192 bits.
fn rsa_accepts<S: SignatureScheme>(
    key: &[u8],
    scheme: S,
    summed: &[u8],
    signature: &[u8],
) -> bool {
    let components = || -> Result<(BigUint, BigUint)> {
        let (body, _) = Der::new(key).expect(0x30)?;
        let mut body = Der::new(body);
        let (modulus, _) = body.expect(0x02)?;
        let (exponent, _) = body.expect(0x02)?;
        Ok((BigUint::from_bytes_be(modulus), BigUint::from_bytes_be(exponent)))
    };
    let Ok((modulus, exponent)) = components() else {
        return false;
    };
    if !RSA_BITS.contains(&modulus.bits()) {
        return false;
    }
    RsaPublicKey::new_with_max_size(modulus, exponent, *RSA_BITS.end())
        .is_ok_and(|public| public.verify(scheme, summed, signature).is_ok())
}

/// Returns `true` when an ASN.1 ECDSA P-256 signature over the message sum
/// holds; a longer sum keeps its leftmost 256 bits.
fn p256_accepts(point: &[u8], summed: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
        p256::ecdsa::Signature::from_der(signature),
    ) else {
        return false;
    };
    key.verify_prehash(summed, &signature).is_ok()
}

/// Returns `true` when an ASN.1 ECDSA P-384 signature over the message sum
/// holds; a shorter sum reads as a left-padded integer.
fn p384_accepts(point: &[u8], summed: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
        p384::ecdsa::Signature::from_der(signature),
    ) else {
        return false;
    };
    key.verify_prehash(summed, &signature).is_ok()
}

/// Returns `true` when a certificate name covers a host name.
fn matches(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(suffix) => host.split_once('.').is_some_and(|(label, rest)| {
            !label.is_empty() && rest.eq_ignore_ascii_case(suffix)
        }),
        None => name.eq_ignore_ascii_case(host),
    }
}

/// Maps a public key identifier to the algorithm it names.
fn key_kind(oid: &[u8], parameters: &[u8]) -> Result<KeyKind> {
    match oid {
        // rsaEncryption
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] => {
            Ok(KeyKind::Rsa)
        }
        // id-ecPublicKey
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => {
            let (curve, _) = Der::new(parameters).expect(0x06)?;
            match curve {
                // prime256v1
                [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => {
                    Ok(KeyKind::P256)
                }
                // secp384r1
                [0x2b, 0x81, 0x04, 0x00, 0x22] => Ok(KeyKind::P384),
                _ => bail!(Unsupported, "the certificate names another curve"),
            }
        }
        _ => bail!(Unsupported, "the certificate names another key algorithm"),
    }
}

/// Maps a signature identifier to the algorithm it names.
fn signature_kind(oid: &[u8], parameters: &[u8]) -> Result<SignatureKind> {
    match oid {
        // sha256WithRSAEncryption
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => {
            Ok(SignatureKind::RsaPkcs1Sha256)
        }
        // sha384WithRSAEncryption
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => {
            Ok(SignatureKind::RsaPkcs1Sha384)
        }
        // sha512WithRSAEncryption
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => {
            Ok(SignatureKind::RsaPkcs1Sha512)
        }
        // id-RSASSA-PSS names its checksum in the parameters.
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => {
            let (body, _) = Der::new(parameters).expect(0x30)?;
            let mut body = Der::new(body);
            if body.peek() != Some(0xa0) {
                bail!(Unsupported, "the padding names no sum algorithm");
            }
            let (sum_algorithm, _) = body.expect(0xa0)?;
            let (sum_algorithm, _) = Der::new(sum_algorithm).expect(0x30)?;
            let (oid, _) = algorithm(sum_algorithm)?;
            match oid {
                [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => {
                    Ok(SignatureKind::RsaPssSha256)
                }
                [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => {
                    Ok(SignatureKind::RsaPssSha384)
                }
                [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => {
                    Ok(SignatureKind::RsaPssSha512)
                }
                _ => bail!(Unsupported, "the padding names another sum algorithm"),
            }
        }
        // ecdsa-with-SHA256
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => {
            Ok(SignatureKind::EcdsaSha256)
        }
        // ecdsa-with-SHA384
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => {
            Ok(SignatureKind::EcdsaSha384)
        }
        _ => bail!(Unsupported, "the certificate names another signature"),
    }
}

/// Finds the first position of a pattern.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Decodes base64, skipping the line breaks a bundle carries.
fn decode_base64(text: &[u8]) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0_u32;
    let mut bits = 0_u32;
    for byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => bail!(InvalidData, "the bundle is not base64"),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(u8::try_from((accumulator >> bits) & 0xff).unwrap_or_default());
        }
    }
    Ok(output)
}

/// Splits the certificates out of a PEM bundle.
pub fn read_pem(bundle: &[u8]) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";

    let mut roots = Vec::new();
    let mut offset = 0;
    while let Some(start) = find(&bundle[offset..], BEGIN) {
        let body = offset + start + BEGIN.len();
        let Some(stop) = find(&bundle[body..], END) else {
            break;
        };
        roots.push(decode_base64(&bundle[body..body + stop])?);
        offset = body + stop + END.len();
    }
    if roots.is_empty() {
        bail!(NotFound, "the trust bundle holds no certificate");
    }
    Ok(roots)
}

/// Decodes one PKCS#1 RSA private key and keeps its contents out of errors.
pub fn read_rsa_key_pem(bundle: &[u8]) -> Result<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN RSA PRIVATE KEY-----";
    const END: &[u8] = b"-----END RSA PRIVATE KEY-----";
    if bundle.len() > 32 * 1024 {
        bail!(InvalidInput, "the client private key is too large");
    }
    let start = find(bundle, BEGIN).ok_or_else(|| {
        error!(Unsupported, "the client private key must be PKCS#1 RSA PEM")
    })?;
    let body = start + BEGIN.len();
    let stop = find(&bundle[body..], END).ok_or_else(|| {
        error!(InvalidData, "the client private key PEM is incomplete")
    })?;
    if find(&bundle[body + stop + END.len()..], BEGIN).is_some() {
        bail!(InvalidInput, "the client private key PEM has multiple keys");
    }
    decode_base64(&bundle[body..body + stop])
}

/// Checks the server's certificate chain and returns its leaf.
pub fn check_chain<'a>(
    chain: &'a [Vec<u8>],
    roots: &'a [Vec<u8>],
    host: &str,
    now: i64,
) -> Result<Certificate<'a>> {
    let leaf = chain.first().ok_or_else(|| {
        error!(PermissionDenied, "the server sent no certificate")
    })?;
    let leaf = Certificate::parse(leaf)?;
    if now < leaf.not_before || now > leaf.not_after {
        bail!(PermissionDenied, "the server certificate is out of date");
    }
    if !leaf.covers(host)? {
        bail!(
            PermissionDenied,
            "the server certificate names another host"
        );
    }
    if !leaf.serves {
        bail!(
            PermissionDenied,
            "the server certificate is not for servers"
        );
    }

    let issuers = chain
        .get(1..)
        .unwrap_or_default()
        .iter()
        .filter_map(|bytes| Certificate::parse(bytes).ok())
        .collect::<Vec<_>>();
    let anchors = roots
        .iter()
        .filter_map(|bytes| Certificate::parse(bytes).ok())
        .collect::<Vec<_>>();

    let mut used = alloc::vec![false; issuers.len()];
    let mut issuer = leaf.issuer;
    let mut tbs = leaf.tbs;
    let mut signature = leaf.signature;
    let mut kind = leaf
        .signature_kind
        .ok_or_else(|| error!(Unsupported, "the leaf signature is unknown"))?;

    for depth in 0..DEPTH_MAX {
        let anchor = anchors.iter().find(|anchor| {
            anchor.subject == issuer
                && anchor.is_authority
                && anchor.path_len.is_none_or(|limit| limit >= depth)
                && anchor.check_signature(kind, tbs, signature).is_ok()
        });
        if let Some(anchor) = anchor {
            if now < anchor.not_before || now > anchor.not_after {
                bail!(PermissionDenied, "the trust anchor is out of date");
            }
            return Ok(leaf);
        }
        let next = issuers.iter().enumerate().find(|(index, candidate)| {
            !used[*index]
                && candidate.subject == issuer
                && candidate.is_authority
                && candidate.path_len.is_none_or(|limit| limit >= depth)
                && now >= candidate.not_before
                && now <= candidate.not_after
                && candidate.check_signature(kind, tbs, signature).is_ok()
        });
        let Some((index, candidate)) = next else {
            break;
        };
        used[index] = true;
        issuer = candidate.issuer;
        tbs = candidate.tbs;
        signature = candidate.signature;
        kind = candidate.signature_kind.ok_or_else(|| {
            error!(Unsupported, "an issuer signature is unknown")
        })?;
    }
    bail!(
        PermissionDenied,
        "the certificate path reaches no trusted root"
    )
}
