//! An embedded RSA or EC client identity for TLS client authentication.

use alloc::vec::Vec;

use p256::ecdsa::signature::Signer;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rsa::{
    Pkcs1v15Sign, Pss, RsaPrivateKey, RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    pkcs8::DecodePrivateKey,
    traits::{PublicKeyParts, SignatureScheme},
};
use sha2::{Digest, Sha256};
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};
use zeroize::Zeroizing;

use crate::{
    consts::{
        handshake::CERTIFICATE,
        identity::{
            EC_KEY_BEGIN, EC_KEY_END, PKCS8_BEGIN, PKCS8_END, RSA_KEY_BEGIN,
            RSA_KEY_END,
        },
        scheme::{
            ECDSA_P256_SHA256, ECDSA_P384_SHA384, RSA_PKCS1_SHA256,
            RSA_PSS_RSAE_SHA256,
        },
    },
    record::be24_bytes,
    x509::{self, Certificate},
};

/// A checked certificate chain and its matching private key.
pub struct Identity {
    chain: Vec<Vec<u8>>,
    key: PrivateKey,
}

/// The private key of a client identity.
enum PrivateKey {
    Rsa(RsaPrivateKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

/// The DER of the one private key between `begin` and `end` in `pem`, or
/// `None` when `pem` holds zero keys of that kind.
fn pem_key(
    pem: &[u8],
    begin: &[u8],
    end: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if pem.len() > 32 * 1024 {
        bail!(InvalidInput, "the client private key is too large");
    }
    let Some(start) = x509::find(pem, begin) else {
        return Ok(None);
    };
    let body = start + begin.len();
    let stop = x509::find(&pem[body..], end).ok_or_else(|| {
        error!(InvalidData, "the client private key PEM is incomplete")
    })?;
    if x509::find(&pem[body + stop + end.len()..], begin).is_some() {
        bail!(InvalidInput, "the client private key PEM has multiple keys");
    }
    let private_der =
        x509::decode_base64(&pem[body..body + stop]).map_err(malformed)?;
    Ok(Some(Zeroizing::new(private_der)))
}

/// The error of a private key DER outside the grammar of its kind.
fn malformed<E>(_: E) -> wasm_direct_core::error::Error {
    error!(InvalidData, "the client private key is malformed")
}

/// The error of a client key whose signing answers an error.
fn unsigned<E>(_: E) -> wasm_direct_core::error::Error {
    error!(
        PermissionDenied,
        "signing with the client certificate key answers an error"
    )
}

/// Signs the SHA-256 sum of `covered` with an RSA key under `padding`, its
/// randomness drawn from `seed`.
fn rsa_sign(
    key: &RsaPrivateKey,
    padding: impl SignatureScheme,
    covered: &[u8],
    seed: [u8; 32],
) -> Result<Vec<u8>> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let sum = Sha256::digest(covered);
    key.sign_with_rng(&mut rng, padding, &sum).map_err(unsigned)
}

/// The signing key of the EC curve crate `$curve` out of the private key
/// DER `$der` (PKCS#8 when `$pkcs8`, SEC1 otherwise), as the [`PrivateKey`]
/// variant `$variant`, once its public key equals the certificate's
/// `$public`.
macro ec_key(
    $curve:ident,
    $variant:ident,
    $der:expr,
    $pkcs8:expr,
    $public:expr
) {{
    let secret = if $pkcs8 {
        $curve::SecretKey::from_pkcs8_der($der).map_err(malformed)?
    } else {
        $curve::SecretKey::from_sec1_der($der).map_err(malformed)?
    };
    let key = $curve::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
        .map_err(malformed)?;
    let public = $curve::PublicKey::from_sec1_bytes($public).map_err(|_| {
        error!(InvalidData, "the client certificate EC key is malformed")
    })?;
    if secret.public_key() != public {
        bail!(
            PermissionDenied,
            "the client certificate and private key differ"
        );
    }
    PrivateKey::$variant(key)
}}

impl Identity {
    /// Parses embedded PEM and checks that the private key matches its leaf.
    pub fn parse(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        if cert_pem.len() > 256 * 1024 {
            bail!(InvalidInput, "the client certificate chain is too large");
        }
        let chain = x509::read_pem(cert_pem)?;
        let leaf = Certificate::parse(&chain[0])?;
        if !leaf.permits_client_auth() {
            bail!(
                PermissionDenied,
                "the certificate requires the client authentication usage"
            );
        }
        if let Some((scheme, public)) = leaf.ec_public_key() {
            let (private_der, pkcs8) = match pem_key(
                key_pem,
                PKCS8_BEGIN,
                PKCS8_END,
            )? {
                Some(der) => (der, true),
                None => (
                    pem_key(key_pem, EC_KEY_BEGIN, EC_KEY_END)?.ok_or_else(
                        || {
                            error!(
                                Unsupported,
                                "the client EC key requires SEC1 or PKCS#8 PEM"
                            )
                        },
                    )?,
                    false,
                ),
            };
            let key = if scheme == ECDSA_P256_SHA256 {
                ec_key!(p256, P256, &private_der, pkcs8, public)
            } else {
                ec_key!(p384, P384, &private_der, pkcs8, public)
            };
            return Ok(Self { chain, key });
        }
        let public = RsaPublicKey::from_pkcs1_der(leaf.rsa_public_key()?)
            .map_err(|_| {
                error!(
                    InvalidData,
                    "the client certificate RSA key is malformed"
                )
            })?;
        let key = match pem_key(key_pem, PKCS8_BEGIN, PKCS8_END)? {
            Some(private_der) => RsaPrivateKey::from_pkcs8_der(&private_der)
                .map_err(malformed)?,
            None => {
                let private_der = pem_key(key_pem, RSA_KEY_BEGIN, RSA_KEY_END)?
                    .ok_or_else(|| {
                        error!(
                            Unsupported,
                            "the client RSA key requires PKCS#1 or PKCS#8 PEM"
                        )
                    })?;
                RsaPrivateKey::from_pkcs1_der(&private_der)
                    .map_err(malformed)?
            }
        };
        if !(2048..=4096).contains(&key.n().bits()) {
            bail!(Unsupported, "the client RSA key requires 2048 to 4096 bits");
        }
        if key.to_public_key() != public {
            bail!(
                PermissionDenied,
                "the client certificate and private key differ"
            );
        }
        Ok(Self {
            chain,
            key: PrivateKey::Rsa(key),
        })
    }

    /// Returns the TLS signature scheme selected by the client certificate.
    pub fn signature_scheme(&self) -> u16 {
        match &self.key {
            PrivateKey::Rsa(_) => RSA_PSS_RSAE_SHA256,
            PrivateKey::P256(_) => ECDSA_P256_SHA256,
            PrivateKey::P384(_) => ECDSA_P384_SHA384,
        }
    }

    /// Selects a TLS 1.2 signature in the server's offered order.
    pub fn signature_scheme12(
        &self,
        certificate_types: &[u8],
        schemes: &[u8],
    ) -> Option<u16> {
        let certificate_type = match &self.key {
            PrivateKey::Rsa(_) => 1,
            PrivateKey::P256(_) | PrivateKey::P384(_) => 64,
        };
        if !certificate_types.contains(&certificate_type)
            || !schemes.len().is_multiple_of(2)
        {
            return None;
        }
        schemes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
            .find(|scheme| match &self.key {
                PrivateKey::Rsa(_) => {
                    matches!(*scheme, RSA_PKCS1_SHA256 | RSA_PSS_RSAE_SHA256)
                }
                PrivateKey::P256(_) => *scheme == ECDSA_P256_SHA256,
                PrivateKey::P384(_) => *scheme == ECDSA_P384_SHA384,
            })
    }

    /// Encodes the Certificate handshake message of the chain; the TLS 1.3
    /// form (`tls13`) adds the empty request context and one empty
    /// extension block per certificate.
    pub fn certificate_message(&self, tls13: bool) -> Result<Vec<u8>> {
        let mut list = Vec::new();
        for certificate in &self.chain {
            list.extend_from_slice(&be24_bytes(certificate.len())?);
            list.extend_from_slice(certificate);
            if tls13 {
                list.extend_from_slice(&[0, 0]);
            }
        }
        let context = usize::from(tls13);
        let mut message = Vec::with_capacity(7 + context + list.len());
        message.push(CERTIFICATE);
        message.extend_from_slice(&be24_bytes(context + 3 + list.len())?);
        if tls13 {
            message.push(0);
        }
        message.extend_from_slice(&be24_bytes(list.len())?);
        message.extend_from_slice(&list);
        Ok(message)
    }

    /// Signs the TLS 1.2 handshake transcript with the selected algorithm.
    pub fn sign12(
        &self,
        covered: &[u8],
        seed: [u8; 32],
        scheme: u16,
    ) -> Result<Vec<u8>> {
        match (&self.key, scheme) {
            (PrivateKey::Rsa(key), RSA_PKCS1_SHA256) => {
                rsa_sign(key, Pkcs1v15Sign::new::<Sha256>(), covered, seed)
            }
            (PrivateKey::Rsa(_), RSA_PSS_RSAE_SHA256)
            | (PrivateKey::P256(_), ECDSA_P256_SHA256)
            | (PrivateKey::P384(_), ECDSA_P384_SHA384) => {
                self.sign(covered, seed)
            }
            _ => bail!(
                Unsupported,
                "the client certificate signature requires a scheme its key supports"
            ),
        }
    }

    /// Signs the TLS 1.3 client transcript with the certificate's algorithm.
    pub fn sign(&self, covered: &[u8], seed: [u8; 32]) -> Result<Vec<u8>> {
        match &self.key {
            PrivateKey::Rsa(key) => {
                rsa_sign(key, Pss::new_blinded::<Sha256>(), covered, seed)
            }
            PrivateKey::P256(key) => {
                let signature: p256::ecdsa::Signature =
                    key.try_sign(covered).map_err(unsigned)?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            PrivateKey::P384(key) => {
                let signature: p384::ecdsa::Signature =
                    key.try_sign(covered).map_err(unsigned)?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
        }
    }
}
