//! An embedded RSA or EC client identity for TLS client authentication.

use alloc::{vec, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use p256::ecdsa::signature::Signer;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rsa::{
    Pkcs1v15Sign, Pss, RsaPrivateKey, RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    pkcs8::DecodePrivateKey,
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};
use zeroize::Zeroizing;

pub use crate::consts::identity::RSA_PSS_RSAE_SHA256;
use crate::consts::identity::{PKCS8_BEGIN, PKCS8_END};
use crate::x509::{self, Certificate};

/// A checked certificate chain and its matching private key.
pub struct Identity {
    chain: Vec<Vec<u8>>,
    key: PrivateKey,
}

enum PrivateKey {
    Rsa(RsaPrivateKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

fn pem_key(
    pem: &[u8],
    begin: &[u8],
    end: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if pem.len() > 32 * 1024 {
        bail!(InvalidInput, "the client private key is too large");
    }
    let Some(start) = pem.windows(begin.len()).position(|value| value == begin)
    else {
        return Ok(None);
    };
    let body = start + begin.len();
    let stop = pem[body..]
        .windows(end.len())
        .position(|value| value == end)
        .ok_or_else(|| {
            error!(InvalidData, "the client private key PEM is incomplete")
        })?;
    if pem[body + stop + end.len()..]
        .windows(begin.len())
        .any(|value| value == begin)
    {
        bail!(InvalidInput, "the client private key PEM has multiple keys");
    }
    let encoded = Zeroizing::new(
        pem[body..body + stop]
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect::<Vec<_>>(),
    );
    let private_der = STANDARD.decode(encoded.as_slice()).map_err(|_| {
        error!(InvalidData, "the client private key is malformed")
    })?;
    Ok(Some(Zeroizing::new(private_der)))
}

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
                "the certificate does not permit client authentication"
            );
        }
        if let Some((scheme, public)) = leaf.ec_public_key() {
            let (private_der, pkcs8) =
                if let Some(der) = pem_key(key_pem, PKCS8_BEGIN, PKCS8_END)? {
                    (der, true)
                } else {
                    let der = pem_key(
                        key_pem,
                        b"-----BEGIN EC PRIVATE KEY-----",
                        b"-----END EC PRIVATE KEY-----",
                    )?
                    .ok_or_else(|| {
                        error!(
                            Unsupported,
                            "the client EC key requires SEC1 or PKCS#8 PEM"
                        )
                    })?;
                    (der, false)
                };
            let key =
                if scheme == 0x0403 {
                    let secret =
                        if pkcs8 {
                            p256::SecretKey::from_pkcs8_der(&private_der)
                                .map_err(|_| {
                                    error!(
                                        InvalidData,
                                        "the client EC private key is malformed"
                                    )
                                })?
                        } else {
                            p256::SecretKey::from_sec1_der(&private_der)
                                .map_err(|_| {
                                    error!(
                                        InvalidData,
                                        "the client EC private key is malformed"
                                    )
                                })?
                        };
                    let key =
                        p256::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
                            .map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the client EC private key is malformed"
                                )
                            })?;
                    let public = p256::PublicKey::from_sec1_bytes(public)
                        .map_err(|_| {
                            error!(
                                InvalidData,
                                "the client certificate EC key is malformed"
                            )
                        })?;
                    if secret.public_key() != public {
                        bail!(
                            PermissionDenied,
                            "the client certificate and private key differ"
                        );
                    }
                    PrivateKey::P256(key)
                } else {
                    let secret =
                        if pkcs8 {
                            p384::SecretKey::from_pkcs8_der(&private_der)
                                .map_err(|_| {
                                    error!(
                                        InvalidData,
                                        "the client EC private key is malformed"
                                    )
                                })?
                        } else {
                            p384::SecretKey::from_sec1_der(&private_der)
                                .map_err(|_| {
                                    error!(
                                        InvalidData,
                                        "the client EC private key is malformed"
                                    )
                                })?
                        };
                    let key =
                        p384::ecdsa::SigningKey::from_bytes(&secret.to_bytes())
                            .map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the client EC private key is malformed"
                                )
                            })?;
                    let public = p384::PublicKey::from_sec1_bytes(public)
                        .map_err(|_| {
                            error!(
                                InvalidData,
                                "the client certificate EC key is malformed"
                            )
                        })?;
                    if secret.public_key() != public {
                        bail!(
                            PermissionDenied,
                            "the client certificate and private key differ"
                        );
                    }
                    PrivateKey::P384(key)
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
        let key = if let Some(private_der) =
            pem_key(key_pem, PKCS8_BEGIN, PKCS8_END)?
        {
            RsaPrivateKey::from_pkcs8_der(&private_der).map_err(|_| {
                error!(InvalidData, "the client RSA private key is malformed")
            })?
        } else {
            let private_der = Zeroizing::new(x509::read_rsa_key_pem(key_pem)?);
            RsaPrivateKey::from_pkcs1_der(&private_der).map_err(|_| {
                error!(InvalidData, "the client RSA private key is malformed")
            })?
        };
        if !(2048..=4096).contains(&key.n().bits()) {
            bail!(Unsupported, "the client RSA key size is unsupported");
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
            PrivateKey::P256(_) => 0x0403,
            PrivateKey::P384(_) => 0x0503,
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
                    matches!(*scheme, 0x0401 | RSA_PSS_RSAE_SHA256)
                }
                PrivateKey::P256(_) => *scheme == 0x0403,
                PrivateKey::P384(_) => *scheme == 0x0503,
            })
    }

    /// Encodes the TLS 1.2 Certificate handshake message.
    pub fn certificate_message12(&self) -> Result<Vec<u8>> {
        let mut list = Vec::new();
        for certificate in &self.chain {
            let length = u32::try_from(certificate.len()).map_err(|_| {
                error!(InvalidInput, "a client certificate is too large")
            })?;
            if length > 0x00ff_ffff {
                bail!(InvalidInput, "a client certificate is too large");
            }
            list.extend_from_slice(&length.to_be_bytes()[1..]);
            list.extend_from_slice(certificate);
        }
        let length = u32::try_from(list.len()).map_err(|_| {
            error!(InvalidInput, "the client certificate list is too large")
        })?;
        if length > 0x00ff_ffff - 3 {
            bail!(InvalidInput, "the client certificate list is too large");
        }
        let mut message = vec![11];
        message.extend_from_slice(&(length + 3).to_be_bytes()[1..]);
        message.extend_from_slice(&length.to_be_bytes()[1..]);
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
            (PrivateKey::Rsa(key), 0x0401) => {
                let mut rng = ChaCha20Rng::from_seed(seed);
                let sum = Sha256::digest(covered);
                key.sign_with_rng(&mut rng, Pkcs1v15Sign::new::<Sha256>(), &sum)
                    .map_err(|_| {
                        error!(
                            PermissionDenied,
                            "the client certificate signature failed"
                        )
                    })
            }
            (PrivateKey::Rsa(_), RSA_PSS_RSAE_SHA256)
            | (PrivateKey::P256(_), 0x0403)
            | (PrivateKey::P384(_), 0x0503) => self.sign(covered, seed),
            _ => bail!(
                Unsupported,
                "the client certificate signature algorithm is unsupported"
            ),
        }
    }

    /// Encodes the TLS 1.3 Certificate handshake message.
    pub fn certificate_message(&self) -> Result<Vec<u8>> {
        let mut list = Vec::new();
        for certificate in &self.chain {
            let length = u32::try_from(certificate.len()).map_err(|_| {
                error!(InvalidInput, "a client certificate is too large")
            })?;
            if length > 0x00ff_ffff {
                bail!(InvalidInput, "a client certificate is too large");
            }
            list.extend_from_slice(&length.to_be_bytes()[1..]);
            list.extend_from_slice(certificate);
            list.extend_from_slice(&[0, 0]);
        }
        let length = u32::try_from(list.len()).map_err(|_| {
            error!(InvalidInput, "the client certificate list is too large")
        })?;
        if length > 0x00ff_ffff - 4 {
            bail!(InvalidInput, "the client certificate list is too large");
        }
        let mut body = vec![0];
        body.extend_from_slice(&length.to_be_bytes()[1..]);
        body.extend_from_slice(&list);
        let length = u32::try_from(body.len()).map_err(|_| {
            error!(InvalidInput, "the client certificate message is too large")
        })?;
        let mut message = vec![11];
        message.extend_from_slice(&length.to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        Ok(message)
    }

    /// Signs the TLS 1.3 client transcript with the certificate's algorithm.
    pub fn sign(&self, covered: &[u8], seed: [u8; 32]) -> Result<Vec<u8>> {
        match &self.key {
            PrivateKey::Rsa(key) => {
                let mut rng = ChaCha20Rng::from_seed(seed);
                let sum = Sha256::digest(covered);
                key.sign_with_rng(&mut rng, Pss::new_blinded::<Sha256>(), &sum)
                    .map_err(|_| {
                        error!(
                            PermissionDenied,
                            "the client certificate signature failed"
                        )
                    })
            }
            PrivateKey::P256(key) => {
                let signature: p256::ecdsa::Signature =
                    key.try_sign(covered).map_err(|_| {
                        error!(
                            PermissionDenied,
                            "the client certificate signature failed"
                        )
                    })?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
            PrivateKey::P384(key) => {
                let signature: p384::ecdsa::Signature =
                    key.try_sign(covered).map_err(|_| {
                        error!(
                            PermissionDenied,
                            "the client certificate signature failed"
                        )
                    })?;
                Ok(signature.to_der().as_bytes().to_vec())
            }
        }
    }
}
