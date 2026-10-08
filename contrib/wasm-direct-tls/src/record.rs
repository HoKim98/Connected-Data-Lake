//! The TLS 1.3 and TLS 1.2 AEAD record layer.

use alloc::vec::Vec;

use aes_gcm::{
    Aes128Gcm, KeyInit,
    aead::{AeadInPlace, generic_array::GenericArray},
};
use chacha20poly1305::ChaCha20Poly1305;
use wasm_direct_core::{
    error::{bail, error},
    fd::RawFd,
    result::Result,
};

use crate::consts::record::TAG_LEN;
pub use crate::consts::record::{
    ALERT, APPLICATION, CHANGE_CIPHER_SPEC, HANDSHAKE, PLAINTEXT_MAX,
};
use crate::{
    client::{Halt, recv_exact, recv_exact_halting, send_all},
    schedule::{self, CipherSuite, IV_LEN, Sum},
};

/// The two byte big-endian form of a record or field length.
pub(crate) fn be16(length: usize) -> Result<[u8; 2]> {
    u16::try_from(length)
        .map(u16::to_be_bytes)
        .map_err(|_| error!(InvalidData, "a length exceeds its two byte field"))
}

/// A three byte big-endian length.
pub(crate) fn be24(bytes: &[u8]) -> usize {
    usize::from(bytes[0]) << 16
        | usize::from(bytes[1]) << 8
        | usize::from(bytes[2])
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
        .map_err(|_| error!(Other, "the record could not be sealed"))?;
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
        let failed = || error!(PermissionDenied, "a record failed to open");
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
            secret: [0; 32],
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
        let sequence = self.sequence.to_be_bytes();
        for (byte, counter) in bytes[IV_LEN - 8..].iter_mut().zip(sequence) {
            *byte ^= counter;
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| error!(Other, "the record sequence is exhausted"))?;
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
        let mut record = Vec::with_capacity(5 + length);
        record.push(APPLICATION);
        record.extend_from_slice(&[3, 3]);
        record.extend_from_slice(&be16(length)?);
        let header: [u8; 5] = record[..5]
            .try_into()
            .map_err(|_| error!(Other, "the record header is malformed"))?;

        record.extend_from_slice(plaintext);
        record.push(kind);
        let nonce = self.nonce()?;
        let tag = self.key.seal(nonce, &header, &mut record[5..])?;
        record.extend_from_slice(&tag);
        send_all(fd, &record).await
    }

    /// Reads one protected record and returns its type and plaintext.
    pub async fn recv(&mut self, fd: RawFd) -> Result<(u8, Vec<u8>)> {
        if self.tls12 {
            let mut header = Vec::with_capacity(5);
            recv_exact(fd, &mut header, 5).await?;
            let length = tls12_length(&header)?;
            let mut body = Vec::with_capacity(length);
            recv_exact(fd, &mut body, length).await?;
            return self.open_tls12(header[0], body);
        }
        loop {
            let (kind, body) = read_record(fd).await?;
            if let Some(frame) = self.open_tls13(kind, body)? {
                return Ok(frame);
            }
        }
    }

    /// Reads one protected record, or answers `Ok(None)` when `halt` ends the
    /// read first; a receive in flight at that moment is forgotten with its
    /// buffer, and the caller closes the socket.
    pub async fn recv_halting(
        &mut self,
        fd: RawFd,
        halt: &dyn Halt,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        if self.tls12 {
            let mut header = Vec::with_capacity(5);
            if !recv_exact_halting(fd, &mut header, 5, halt).await? {
                return Ok(None);
            }
            let length = tls12_length(&header)?;
            let mut body = Vec::with_capacity(length);
            if !recv_exact_halting(fd, &mut body, length, halt).await? {
                return Ok(None);
            }
            return self.open_tls12(header[0], body).map(Some);
        }
        loop {
            let Some((kind, body)) = read_record_halting(fd, halt).await?
            else {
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
        let mut header = [0; 5];
        header[0] = APPLICATION;
        header[1] = 3;
        header[2] = 3;
        header[3..].copy_from_slice(&be16(body.len())?);
        let nonce = self.nonce()?;
        let length = self.key.open(nonce, &header, &mut body)?;
        body.truncate(length);
        while body.last() == Some(&0) {
            body.pop();
        }
        let kind = body
            .pop()
            .ok_or_else(|| error!(InvalidData, "a record carries no type"))?;
        // NOTE: `close_notify` ends the stream, so it travels to the
        // caller. Every other alert stops the connection here.
        if kind == ALERT && body != [1, 0] {
            let (level, description) = (body.first(), body.last());
            bail!(
                ConnectionAborted,
                "the peer sent alert level {level:?} code {description:?}",
            );
        }
        Ok(Some((kind, body)))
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
        send_all(fd, &record).await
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
        let plaintext = body[8..8 + length].to_vec();
        if kind == ALERT && plaintext != [1, 0] {
            let (level, description) = (plaintext.first(), plaintext.last());
            bail!(
                ConnectionAborted,
                "the peer sent alert level {level:?} code {description:?}"
            );
        }
        Ok((kind, plaintext))
    }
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

/// Ends a stream on a two-byte alert record.
fn record_frame(header: &[u8], body: Vec<u8>) -> Result<(u8, Vec<u8>)> {
    if header[0] == ALERT && body.len() == 2 {
        bail!(
            ConnectionAborted,
            "the peer sent alert level {} description {}",
            body[0],
            body[1],
        );
    }
    Ok((header[0], body))
}

/// Reads one raw record off the socket with its protection intact.
pub async fn read_record(fd: RawFd) -> Result<(u8, Vec<u8>)> {
    let mut header = Vec::with_capacity(5);
    recv_exact(fd, &mut header, 5).await?;
    let length = record_length(&header)?;
    let mut body = Vec::with_capacity(length);
    recv_exact(fd, &mut body, length).await?;
    record_frame(&header, body)
}

/// Reads one raw record off the socket, or answers `Ok(None)` when `halt`
/// ends the read first.
pub async fn read_record_halting(
    fd: RawFd,
    halt: &dyn Halt,
) -> Result<Option<(u8, Vec<u8>)>> {
    let mut header = Vec::with_capacity(5);
    if !recv_exact_halting(fd, &mut header, 5, halt).await? {
        return Ok(None);
    }
    let length = record_length(&header)?;
    let mut body = Vec::with_capacity(length);
    if !recv_exact_halting(fd, &mut body, length, halt).await? {
        return Ok(None);
    }
    record_frame(&header, body).map(Some)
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
    send_all(fd, &record).await
}
