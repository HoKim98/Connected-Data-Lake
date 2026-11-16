//! The TLS 1.2 and 1.3 key schedules over SHA-256.

use alloc::{vec, vec::Vec};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::handshake::{AES_128_GCM, CHACHA20_POLY1305};
pub use crate::consts::schedule::{IV_LEN, SUM_LEN, ZERO};

/// HMAC over SHA-256.
type Mac256 = Hmac<Sha256>;

/// Starts an HMAC-SHA256 keyed by `key`.
fn keyed(key: &[u8]) -> Mac256 {
    <Mac256 as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes keys of every length"))
}

/// Returns the HMAC-SHA256 of `message` under a keyed context.
fn sign(key: &Mac256, message: &[u8]) -> Sum {
    let mut context = key.clone();
    context.update(message);
    context.finalize().into_bytes().into()
}

/// The negotiated TLS 1.3 record algorithm.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl CipherSuite {
    /// Reads the server's cipher suite identifier.
    pub fn from_wire(value: u16) -> Result<Self> {
        match value {
            AES_128_GCM => Ok(Self::Aes128Gcm),
            CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            _ => {
                bail!(Unsupported, "the server chose cipher suite {value:#06x}")
            }
        }
    }

    /// The exact record key length included in the expansion label.
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// A transcript sum or a derived secret.
pub type Sum = [u8; SUM_LEN];

/// Sums a transcript.
pub fn sum(data: &[u8]) -> Sum {
    Sha256::digest(data).into()
}

/// A TLS 1.3 transcript as its running sum: each message enters once, and
/// each read of the sum finishes a copy of the running state.
#[derive(Clone)]
pub struct Transcript(Sha256);

impl Transcript {
    /// Starts a transcript with the messages `data` holds.
    pub fn new(data: &[u8]) -> Self {
        Self(Sha256::new_with_prefix(data))
    }

    /// Appends one message.
    pub fn push(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    /// The sum of every message so far.
    pub fn sum(&self) -> Sum {
        self.0.clone().finalize().into()
    }
}

/// Runs `HKDF-Extract`.
pub fn extract(salt: &Sum, material: &[u8]) -> Sum {
    sign(&keyed(salt), material)
}

/// Expands TLS 1.2 key material with the negotiated SHA-256 PRF.
pub fn prf12(secret: &[u8], label: &[u8], seed: &[u8], output: &mut [u8]) {
    let key = keyed(secret);
    let mut contents = Vec::with_capacity(label.len() + seed.len());
    contents.extend_from_slice(label);
    contents.extend_from_slice(seed);
    let mut current = sign(&key, &contents);
    for fragment in output.chunks_mut(SUM_LEN) {
        let mut context = key.clone();
        context.update(&current);
        context.update(&contents);
        let block = context.finalize().into_bytes();
        fragment.copy_from_slice(&block[..fragment.len()]);
        current = sign(&key, &current);
    }
}

/// Runs `HKDF-Expand` with a prepared info field.
fn expand(secret: &Sum, info: &[u8], output: &mut [u8]) {
    let key = keyed(secret);
    let mut block = [0; SUM_LEN];
    let mut filled = 0;
    let mut counter = 1_u8;
    while filled < output.len() {
        let mut context = key.clone();
        if filled > 0 {
            context.update(&block);
        }
        context.update(info);
        context.update(&[counter]);
        block.copy_from_slice(&context.finalize().into_bytes());
        let take = (output.len() - filled).min(SUM_LEN);
        output[filled..filled + take].copy_from_slice(&block[..take]);
        filled += take;
        counter += 1;
    }
}

/// Runs `HKDF-Expand-Label`.
pub fn expand_label(
    secret: &Sum,
    label: &str,
    context: &[u8],
    output: &mut [u8],
) {
    let mut info = Vec::with_capacity(16 + label.len() + context.len());
    info.extend_from_slice(
        &u16::try_from(output.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    info.push(u8::try_from(6 + label.len()).unwrap_or(u8::MAX));
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(u8::try_from(context.len()).unwrap_or(u8::MAX));
    info.extend_from_slice(context);
    expand(secret, &info, output)
}

/// Runs `Derive-Secret`.
pub fn derive_secret(secret: &Sum, label: &str, transcript: &Sum) -> Sum {
    let mut output = ZERO;
    expand_label(secret, label, transcript, &mut output);
    output
}

/// Derives the record key and nonce of a traffic secret.
pub fn traffic_keys(
    secret: &Sum,
    suite: CipherSuite,
) -> (Vec<u8>, [u8; IV_LEN]) {
    let mut key = vec![0; suite.key_len()];
    let mut iv = [0; IV_LEN];
    expand_label(secret, "key", &[], &mut key);
    expand_label(secret, "iv", &[], &mut iv);
    (key, iv)
}

/// Derives the traffic secret that follows a `KeyUpdate`.
pub fn next_secret(secret: &Sum) -> Sum {
    let mut output = ZERO;
    expand_label(secret, "traffic upd", &[], &mut output);
    output
}

/// Computes the `finished_data` of a `Finished` message.
pub fn finished_data(secret: &Sum, transcript: &Sum) -> Sum {
    let mut finished = ZERO;
    expand_label(secret, "finished", &[], &mut finished);
    sign(&keyed(&finished), transcript)
}
