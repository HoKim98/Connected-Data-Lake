//! The TLS 1.3 and TLS 1.2 AEAD record layer.

use alloc::vec::Vec;

use aes_gcm::{
    Aes128Gcm, KeyInit,
    aead::{AeadInPlace, generic_array::GenericArray},
};
use chacha20poly1305::ChaCha20Poly1305;
use wasm_direct_core::{
    builtins,
    error::{bail, error},
    fd::RawFd,
    result::Result,
};

use crate::consts::record::TAG_LEN;
pub use crate::consts::record::{
    ALERT, APPLICATION, CHANGE_CIPHER_SPEC, HANDSHAKE, PLAINTEXT_MAX,
};
use crate::{
    client::{Halt, recv_exact},
    schedule::{self, CipherSuite, IV_LEN, Sum, ZERO},
};

/// The two byte big-endian form of a record or field length.
pub(crate) fn be16(length: usize) -> Result<[u8; 2]> {
    u16::try_from(length)
        .map(u16::to_be_bytes)
        .map_err(|_| error!(InvalidData, "a length exceeds its two byte field"))
}

/// The three byte big-endian form of a handshake message or list length.
pub(crate) fn be24_bytes(length: usize) -> Result<[u8; 3]> {
    u32::try_from(length)
        .ok()
        .filter(|length| *length < 1 << 24)
        .map(|length| {
            let [_, high, middle, low] = length.to_be_bytes();
            [high, middle, low]
        })
        .ok_or_else(|| {
            error!(InvalidData, "a length exceeds its three byte field")
        })
}

/// A three byte big-endian length.
pub(crate) fn be24(bytes: &[u8]) -> usize {
    usize::from(bytes[0]) << 16
        | usize::from(bytes[1]) << 8
        | usize::from(bytes[2])
}

/// The header of a TLS 1.3 protected record whose body spans `length`
/// bytes; it is also the authenticated data of that record.
fn header13(length: usize) -> Result<[u8; 5]> {
    let [high, low] = be16(length)?;
    Ok([APPLICATION, 3, 3, high, low])
}

/// The AEAD key of one direction.
#[allow(
    clippy::large_enum_variant,
    reason = "one key lives per direction of a session, and its record path \
              reads it in place"
)]
enum Sealer {
    /// AES-128-GCM.
    Aes(Aes128Gcm),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

impl Sealer {
    /// Builds the key of a record algorithm.
    fn new(suite: CipherSuite, key: &[u8]) -> Result<Self> {
        let rejected =
            |_| error!(Other, "the cipher takes a key of another length");
        Ok(match suite {
            CipherSuite::Aes128Gcm => {
                Self::Aes(Aes128Gcm::new_from_slice(key).map_err(rejected)?)
            }
            CipherSuite::ChaCha20Poly1305 => Self::ChaCha(
                ChaCha20Poly1305::new_from_slice(key).map_err(rejected)?,
            ),
        })
    }

    /// Encrypts `body` in place and returns its tag.
    fn seal(
        &self,
        nonce: [u8; IV_LEN],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; TAG_LEN]> {
        let nonce = GenericArray::from_slice(&nonce);
        let tag = match self {
            Self::Aes(key) => key.encrypt_in_place_detached(nonce, aad, body),
            Self::ChaCha(key) => {
                key.encrypt_in_place_detached(nonce, aad, body)
            }
        }
        .map_err(|_| error!(Other, "sealing the record answers an error"))?;
        Ok(tag.into())
    }

    /// Decrypts a ciphertext followed by its tag in place and returns the
    /// plaintext length.
    fn open(
        &self,
        nonce: [u8; IV_LEN],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<usize> {
        let failed = || {
            error!(
                PermissionDenied,
                "a record requires a matching authentication tag"
            )
        };
        let length = body.len().checked_sub(TAG_LEN).ok_or_else(failed)?;
        let (text, tag) = body.split_at_mut(length);
        let nonce = GenericArray::from_slice(&nonce);
        let tag = GenericArray::from_slice(tag);
        match self {
            Self::Aes(key) => {
                key.decrypt_in_place_detached(nonce, aad, text, tag)
            }
            Self::ChaCha(key) => {
                key.decrypt_in_place_detached(nonce, aad, text, tag)
            }
        }
        .map_err(|_| failed())?;
        Ok(length)
    }
}

/// One direction of a protected stream.
pub struct Protection {
    secret: Sum,
    suite: CipherSuite,
    key: Sealer,
    iv: [u8; IV_LEN],
    sequence: u64,
    tls12: bool,
}

impl Protection {
    /// Builds the protection of a traffic secret.
    pub fn new(secret: &Sum, suite: CipherSuite) -> Result<Self> {
        let (key, iv) = schedule::traffic_keys(secret, suite);
        Ok(Self {
            secret: *secret,
            suite,
            key: Sealer::new(suite, &key)?,
            iv,
            sequence: 0,
            tls12: false,
        })
    }

    /// Builds TLS 1.2 AES-128-GCM protection from its write key and salt.
    pub fn new_tls12(key: &[u8], fixed_iv: &[u8]) -> Result<Self> {
        if key.len() != 16 || fixed_iv.len() != 4 {
            bail!(
                InvalidInput,
                "TLS 1.2 AES-GCM requires a 16-byte key and 4-byte salt"
            );
        }
        let key = Sealer::new(CipherSuite::Aes128Gcm, key)?;
        let mut iv = [0; IV_LEN];
        iv[..4].copy_from_slice(fixed_iv);
        Ok(Self {
            secret: ZERO,
            suite: CipherSuite::Aes128Gcm,
            key,
            iv,
            sequence: 0,
            tls12: true,
        })
    }

    /// Reports the negotiated TLS 1.2 record format.
    pub fn is_tls12(&self) -> bool {
        self.tls12
    }

    /// Moves to the next traffic secret after a `KeyUpdate`.
    pub fn update(&mut self) -> Result<()> {
        if self.tls12 {
            bail!(InvalidData, "KeyUpdate requires TLS 1.3");
        }
        *self = Self::new(&schedule::next_secret(&self.secret), self.suite)?;
        Ok(())
    }

    /// Reserves the next record number for its nonce and authenticated data.
    fn next_sequence(&mut self) -> Result<[u8; 8]> {
        let sequence = self.sequence.to_be_bytes();
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| error!(Other, "the record sequence is exhausted"))?;
        Ok(sequence)
    }

    /// Returns the nonce of the next record and advances the sequence.
    fn nonce(&mut self) -> Result<[u8; IV_LEN]> {
        let mut bytes = self.iv;
        let sequence = self.next_sequence()?;
        for (byte, counter) in bytes[IV_LEN - 8..].iter_mut().zip(sequence) {
            *byte ^= counter;
        }
        Ok(bytes)
    }

    /// Writes one protected record.
    pub async fn send(
        &mut self,
        fd: RawFd,
        kind: u8,
        plaintext: &[u8],
    ) -> Result<()> {
        if self.tls12 {
            return self.send_tls12(fd, kind, plaintext).await;
        }
        if plaintext.len() > PLAINTEXT_MAX {
            bail!(InvalidData, "the record plaintext is too long");
        }
        let length = plaintext.len() + 1 + TAG_LEN;
        let header = header13(length)?;
        let mut record = Vec::with_capacity(5 + length);
        record.extend_from_slice(&header);
        record.extend_from_slice(plaintext);
        record.push(kind);
        let nonce = self.nonce()?;
        let tag = self.key.seal(nonce, &header, &mut record[5..])?;
        record.extend_from_slice(&tag);
        builtins::socket::send_exact(&record, fd).await
    }

    /// Writes a whole message of record type `kind`, split into the records
    /// the layer accepts.
    pub async fn send_message(
        &mut self,
        fd: RawFd,
        kind: u8,
        message: &[u8],
    ) -> Result<()> {
        for fragment in message.chunks(PLAINTEXT_MAX) {
            self.send(fd, kind, fragment).await?;
        }
        Ok(())
    }

    /// Reads one protected record and returns its type and plaintext, or
    /// answers `Ok(None)` when `halt` ends the read first; a receive in
    /// flight at that moment is forgotten with its buffer, and the caller
    /// closes the socket.
    pub async fn recv(
        &mut self,
        fd: RawFd,
        halt: Option<&dyn Halt>,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        if self.tls12 {
            return read_frame(fd, halt, tls12_length)
                .await?
                .map(|(kind, body)| self.open_tls12(kind, body))
                .transpose();
        }
        loop {
            let Some((kind, body)) = read_record(fd, halt).await? else {
                return Ok(None);
            };
            if let Some(frame) = self.open_tls13(kind, body)? {
                return Ok(Some(frame));
            }
        }
    }

    /// Removes the TLS 1.3 protection of one record; `None` for a
    /// compatibility change cipher spec record, which the reader skips.
    fn open_tls13(
        &mut self,
        kind: u8,
        mut body: Vec<u8>,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        if kind == CHANGE_CIPHER_SPEC {
            return Ok(None);
        }
        if kind != APPLICATION {
            bail!(InvalidData, "a plaintext record arrived after the keys");
        }
        let header = header13(body.len())?;
        let nonce = self.nonce()?;
        let length = self.key.open(nonce, &header, &mut body)?;
        let end = body[..length]
            .iter()
            .rposition(|byte| *byte != 0)
            .ok_or_else(|| {
                error!(InvalidData, "the record ends before its type byte")
            })?;
        let kind = body[end];
        body.truncate(end);
        opened(kind, body).map(Some)
    }

    fn aad_tls12(sequence: [u8; 8], kind: u8, length: usize) -> [u8; 13] {
        let mut aad = [0; 13];
        aad[..8].copy_from_slice(&sequence);
        aad[8] = kind;
        aad[9..11].copy_from_slice(&[3, 3]);
        aad[11..].copy_from_slice(
            &u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes(),
        );
        aad
    }

    async fn send_tls12(
        &mut self,
        fd: RawFd,
        kind: u8,
        plaintext: &[u8],
    ) -> Result<()> {
        if plaintext.len() > PLAINTEXT_MAX {
            bail!(InvalidData, "the record plaintext is too long");
        }
        let sequence = self.next_sequence()?;
        let mut nonce = self.iv;
        nonce[4..].copy_from_slice(&sequence);
        let length = 8 + plaintext.len() + TAG_LEN;
        let mut record = Vec::with_capacity(5 + length);
        record.extend_from_slice(&[kind, 3, 3]);
        record.extend_from_slice(&be16(length)?);
        record.extend_from_slice(&sequence);
        record.extend_from_slice(plaintext);
        let aad = Self::aad_tls12(sequence, kind, plaintext.len());
        let tag = self.key.seal(nonce, &aad, &mut record[13..])?;
        record.extend_from_slice(&tag);
        builtins::socket::send_exact(&record, fd).await
    }

    /// Removes the TLS 1.2 protection of one record body.
    fn open_tls12(
        &mut self,
        kind: u8,
        mut body: Vec<u8>,
    ) -> Result<(u8, Vec<u8>)> {
        let length = body.len();
        let sequence = self.next_sequence()?;
        let mut nonce = self.iv;
        nonce[4..].copy_from_slice(&body[..8]);
        let aad = Self::aad_tls12(sequence, kind, length - 8 - TAG_LEN);
        let length = self.key.open(nonce, &aad, &mut body[8..])?;
        body.truncate(8 + length);
        body.drain(..8);
        opened(kind, body)
    }
}

/// Hands a decrypted record on: `close_notify` ends the stream, so it
/// travels to the caller, and every other alert stops the connection here.
fn opened(kind: u8, body: Vec<u8>) -> Result<(u8, Vec<u8>)> {
    if kind == ALERT && body != [1, 0] {
        let (level, description) = (body.first(), body.last());
        bail!(
            ConnectionAborted,
            "the peer sent alert level {level:?} code {description:?}"
        );
    }
    Ok((kind, body))
}

/// The body length of a TLS 1.2 protected record header.
fn tls12_length(header: &[u8]) -> Result<usize> {
    let kind = header[0];
    if header[1..3] != [3, 3]
        || ![HANDSHAKE, APPLICATION, ALERT].contains(&kind)
    {
        bail!(
            InvalidData,
            "TLS 1.2 protected records require their negotiated version and type"
        );
    }
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(8 + TAG_LEN..=PLAINTEXT_MAX + 8 + TAG_LEN).contains(&length) {
        bail!(InvalidData, "the record length is out of range");
    }
    Ok(length)
}

/// The body length of a plaintext record header.
fn record_length(header: &[u8]) -> Result<usize> {
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length > PLAINTEXT_MAX + 256 {
        bail!(InvalidData, "the record length is out of range");
    }
    Ok(length)
}

/// Reads one record header and the body whose length `body_length` reads
/// off that header, or answers `Ok(None)` when `halt` ends the read first.
async fn read_frame(
    fd: RawFd,
    halt: Option<&dyn Halt>,
    body_length: fn(&[u8]) -> Result<usize>,
) -> Result<Option<(u8, Vec<u8>)>> {
    let mut header = Vec::with_capacity(5);
    if !recv_exact(fd, &mut header, 5, halt).await? {
        return Ok(None);
    }
    let length = body_length(&header)?;
    let mut body = Vec::with_capacity(length);
    if !recv_exact(fd, &mut body, length, halt).await? {
        return Ok(None);
    }
    Ok(Some((header[0], body)))
}

/// Reads one raw record off the socket with its protection intact, or
/// answers `Ok(None)` when `halt` ends the read first; a two-byte alert
/// record ends the stream.
pub(crate) async fn read_record(
    fd: RawFd,
    halt: Option<&dyn Halt>,
) -> Result<Option<(u8, Vec<u8>)>> {
    let Some((kind, body)) = read_frame(fd, halt, record_length).await? else {
        return Ok(None);
    };
    if kind == ALERT && body.len() == 2 {
        bail!(
            ConnectionAborted,
            "the peer sent alert level {} description {}",
            body[0],
            body[1],
        );
    }
    Ok(Some((kind, body)))
}

/// Writes one plaintext record.
pub async fn write_record(
    fd: RawFd,
    kind: u8,
    plaintext: &[u8],
    initial_hello: bool,
) -> Result<()> {
    // NOTE: RFC 8446 allows `0x0301` only on the initial `ClientHello`, and
    // servers answer `protocol_version` to it on any other record.
    let version = if initial_hello { [3, 1] } else { [3, 3] };
    let mut record = Vec::with_capacity(5 + plaintext.len());
    record.push(kind);
    record.extend_from_slice(&version);
    record.extend_from_slice(&be16(plaintext.len())?);
    record.extend_from_slice(plaintext);
    builtins::socket::send_exact(&record, fd).await
}
