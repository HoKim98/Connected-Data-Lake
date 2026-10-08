//! The TLS 1.2 and 1.3 client handshakes.

use alloc::{sync::Arc, vec, vec::Vec};

use p256::{
    PublicKey, ecdh::EphemeralSecret, elliptic_curve::sec1::ToEncodedPoint,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail, error},
    fd::RawFd,
    result::Result,
};

use crate::consts::handshake::{
    AES_128_GCM, CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_SIGNATURE,
    CHACHA20_POLY1305, CLIENT_HELLO, CLIENT_SIGNATURE_CONTEXT,
    ECDHE_ECDSA_AES_128_GCM, ECDHE_RSA_AES_128_GCM, ENCRYPTED_EXTENSIONS,
    FINISHED, KEY_UPDATE, RETRY_REQUEST, SECP256R1, SERVER_HELLO,
    SIGNATURE_CONTEXT, TRUST_BUNDLE, X25519,
};
use crate::{
    client::Credentials,
    identity::Identity,
    record::{self, Protection},
    schedule::{self, CipherSuite, Sum, ZERO},
    x509::{self, SignatureKind},
    x25519,
};

/// A protected connection after the handshake completes.
pub struct Session {
    /// The protection the client writes with.
    pub client: Protection,
    /// The protection the server writes with.
    pub server: Protection,
}

/// A cursor over a message body.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    /// Opens a cursor.
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Returns the number of bytes left.
    const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    /// Reads the next bytes.
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let taken = self
            .bytes
            .get(self.offset..self.offset + length)
            .ok_or_else(|| error!(InvalidData, "a message is truncated"))?;
        self.offset += length;
        Ok(taken)
    }

    /// Reads one byte.
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a big endian `u16`.
    fn short(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Reads a block behind a one byte length.
    fn block8(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(self.byte()?);
        self.take(length)
    }

    /// Reads a block behind a two byte length.
    fn block16(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(self.short()?);
        self.take(length)
    }

    /// Reads a block behind a three byte length.
    fn block24(&mut self) -> Result<&'a [u8]> {
        let bytes = self.take(3)?;
        let length = record::be24(bytes);
        self.take(length)
    }
}

/// Appends a block behind a two byte length.
fn block16(output: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let start = output.len();
    output.extend_from_slice(&[0, 0]);
    body(output);
    let length = u16::try_from(output.len() - start - 2).unwrap_or(u16::MAX);
    output[start..start + 2].copy_from_slice(&length.to_be_bytes());
}

/// Appends one extension.
fn extension(output: &mut Vec<u8>, kind: u16, body: impl FnOnce(&mut Vec<u8>)) {
    output.extend_from_slice(&kind.to_be_bytes());
    block16(output, body);
}

/// Builds a `ClientHello` handshake message.
fn client_hello(
    random: &[u8; 32],
    session: &[u8; 32],
    group: u16,
    share: &[u8],
    host: &str,
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(512);
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session);
    body.extend_from_slice(&8_u16.to_be_bytes());
    body.extend_from_slice(&AES_128_GCM.to_be_bytes());
    body.extend_from_slice(&CHACHA20_POLY1305.to_be_bytes());
    body.extend_from_slice(&ECDHE_ECDSA_AES_128_GCM.to_be_bytes());
    body.extend_from_slice(&ECDHE_RSA_AES_128_GCM.to_be_bytes());
    body.extend_from_slice(&[1, 0]);

    let extensions_start = body.len();
    block16(&mut body, |extensions| {
        // server_name
        extension(extensions, 0, |value| {
            block16(value, |list| {
                list.push(0);
                block16(list, |name| name.extend_from_slice(host.as_bytes()));
            });
        });
        // supported_groups
        extension(extensions, 10, |value| {
            block16(value, |list| {
                list.extend_from_slice(&X25519.to_be_bytes());
                list.extend_from_slice(&SECP256R1.to_be_bytes());
            });
        });
        // ec_point_formats, extended_master_secret, renegotiation_info
        extension(extensions, 11, |value| value.extend_from_slice(&[1, 0]));
        extension(extensions, 23, |_| {});
        extension(extensions, 0xff01, |value| value.push(0));
        // signature_algorithms
        extension(extensions, 13, |value| {
            block16(value, |list| {
                for scheme in [
                    0x0403_u16, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501,
                    0x0601,
                ] {
                    list.extend_from_slice(&scheme.to_be_bytes());
                }
            });
        });
        // application_layer_protocol_negotiation
        extension(extensions, 16, |value| {
            block16(value, |list| {
                list.push(8);
                list.extend_from_slice(b"http/1.1");
            });
        });
        // supported_versions
        extension(extensions, 43, |value| {
            value.push(4);
            value.extend_from_slice(&0x0304_u16.to_be_bytes());
            value.extend_from_slice(&0x0303_u16.to_be_bytes());
        });
        // key_share
        extension(extensions, 51, |value| {
            block16(value, |list| {
                list.extend_from_slice(&group.to_be_bytes());
                block16(list, |key| key.extend_from_slice(share));
            });
        });
        if let Some(cookie) = cookie {
            extension(extensions, 44, |value| value.extend_from_slice(cookie));
        }
    });
    if body.len() - extensions_start - 2 > usize::from(u16::MAX) {
        bail!(
            InvalidData,
            "the ClientHello extensions exceed their length field"
        );
    }

    let mut message = Vec::with_capacity(body.len() + 4);
    message.push(CLIENT_HELLO);
    let length = u32::try_from(body.len())
        .ok()
        .filter(|length| *length < 1 << 24)
        .ok_or_else(|| {
            error!(InvalidData, "the ClientHello exceeds its length field")
        })?;
    message.extend_from_slice(&length.to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    Ok(message)
}

/// The parameters from a retry request or a completed ServerHello.
enum ServerHello<'a> {
    Tls12 {
        suite: u16,
        random: &'a [u8],
        extended_master: bool,
    },
    Retry {
        suite: CipherSuite,
        group: Option<u16>,
        cookie: Option<&'a [u8]>,
    },
    Ready {
        suite: CipherSuite,
        group: u16,
        share: &'a [u8],
    },
}

/// Reads the parameters carried by a ServerHello or HelloRetryRequest.
fn server_hello<'a>(
    body: &'a [u8],
    session: &[u8; 32],
) -> Result<ServerHello<'a>> {
    let mut reader = Reader::new(body);
    if reader.short()? != 0x0303 {
        bail!(InvalidData, "the ServerHello legacy version is malformed");
    }
    let random = reader.take(32)?;
    let retry = random == RETRY_REQUEST;
    let returned_session = reader.block8()?;
    if returned_session.len() > 32 {
        bail!(InvalidData, "the server session identifier is too long");
    }
    let wire_suite = reader.short()?;
    if reader.byte()? != 0 {
        bail!(InvalidData, "the server chose a compression method");
    }

    let extensions = if reader.remaining() == 0 {
        &[][..]
    } else {
        reader.block16()?
    };
    if reader.remaining() != 0 {
        bail!(InvalidData, "the ServerHello has trailing data");
    }
    if matches!(wire_suite, ECDHE_ECDSA_AES_128_GCM | ECDHE_RSA_AES_128_GCM) {
        if retry
            || &random[24..] == b"DOWNGRD\x00"
            || &random[24..] == b"DOWNGRD\x01"
        {
            bail!(InvalidData, "the server changed its supported TLS version");
        }
        let mut reader = Reader::new(extensions);
        let mut seen = Vec::new();
        let mut extended_master = false;
        while reader.remaining() > 0 {
            let kind = reader.short()?;
            let value = reader.block16()?;
            if seen.contains(&kind) {
                bail!(InvalidData, "the ServerHello repeats an extension");
            }
            seen.push(kind);
            match kind {
                0 if value.is_empty() => {}
                11 => {
                    let mut points = Reader::new(value);
                    if !points.block8()?.contains(&0) || points.remaining() != 0
                    {
                        bail!(
                            InvalidData,
                            "the server EC point formats are malformed"
                        );
                    }
                }
                16 => {
                    let mut protocols = Reader::new(value);
                    let mut list = Reader::new(protocols.block16()?);
                    if list.block8()? != b"http/1.1"
                        || list.remaining() != 0
                        || protocols.remaining() != 0
                    {
                        bail!(
                            InvalidData,
                            "the server selected another application protocol"
                        );
                    }
                }
                23 if value.is_empty() => extended_master = true,
                0xff01 if value == [0] => {}
                _ => bail!(
                    InvalidData,
                    "the TLS 1.2 ServerHello carries extension {kind}"
                ),
            }
        }
        return Ok(ServerHello::Tls12 {
            suite: wire_suite,
            random,
            extended_master,
        });
    }
    if returned_session != session {
        bail!(InvalidData, "the server did not echo the session");
    }
    let suite = CipherSuite::from_wire(wire_suite)?;
    let mut extensions = Reader::new(extensions);
    let mut share = None;
    let mut group = None;
    let mut version = None;
    let mut cookie = None;
    while extensions.remaining() > 0 {
        let kind = extensions.short()?;
        let value = extensions.block16()?;
        match kind {
            43 => {
                if version.is_some() || value.len() != 2 {
                    bail!(
                        InvalidData,
                        "the ServerHello version extension is malformed"
                    );
                }
                version = Some(Reader::new(value).short()?);
            }
            44 if retry => {
                if cookie.is_some() {
                    bail!(InvalidData, "the retry request repeats its cookie");
                }
                let mut contents = Reader::new(value);
                if contents.block16()?.is_empty() || contents.remaining() != 0 {
                    bail!(InvalidData, "the retry cookie is malformed");
                }
                cookie = Some(value);
            }
            51 => {
                if group.is_some() {
                    bail!(InvalidData, "the ServerHello repeats its key share");
                }
                let mut value = Reader::new(value);
                group = Some(value.short()?);
                if !retry {
                    share = Some(value.block16()?);
                }
                if value.remaining() != 0 {
                    bail!(
                        InvalidData,
                        "the ServerHello key share has trailing data"
                    );
                }
            }
            _ => bail!(InvalidData, "the ServerHello carries extension {kind}"),
        }
    }
    if version != Some(0x0304) {
        bail!(Unsupported, "the server did not choose TLS 1.3");
    }
    if retry {
        if group.is_none() && cookie.is_none() {
            bail!(
                InvalidData,
                "the retry request leaves the ClientHello unchanged"
            );
        }
        if group.is_some_and(|group| group != SECP256R1) {
            bail!(InvalidData, "the retry request chose an ineligible group");
        }
        Ok(ServerHello::Retry {
            suite,
            group,
            cookie,
        })
    } else {
        let group = group.ok_or_else(|| {
            error!(InvalidData, "the server sent no key group")
        })?;
        let share = share.ok_or_else(|| {
            error!(InvalidData, "the server sent no key share")
        })?;
        Ok(ServerHello::Ready {
            suite,
            group,
            share,
        })
    }
}

/// Collects a complete plaintext ServerHello across record boundaries.
async fn read_server_hello(fd: RawFd) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut message = Vec::new();
    loop {
        let (kind, body) = record::read_record(fd).await?;
        if kind == record::CHANGE_CIPHER_SPEC && body == [1] {
            continue;
        }
        if kind != record::HANDSHAKE || body.len() > record::PLAINTEXT_MAX {
            bail!(InvalidData, "the server flight requires a handshake record");
        }
        message.extend_from_slice(&body);
        if message.len() < 4 {
            continue;
        }
        if message[0] != SERVER_HELLO {
            bail!(InvalidData, "the server flight requires a ServerHello");
        }
        let length = record::be24(&message[1..4]);
        if length > 72 + usize::from(u16::MAX) {
            bail!(InvalidData, "the ServerHello length is malformed");
        }
        if message.len() >= length + 4 {
            let remaining = message.split_off(length + 4);
            return Ok((message, remaining));
        }
    }
}

/// Reads the certificate chain out of a `Certificate` message.
fn certificate_chain(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut reader = Reader::new(body);
    reader.block8()?;
    let list = reader.block24()?;
    let mut list = Reader::new(list);
    let mut chain = Vec::new();
    while list.remaining() > 0 {
        chain.push(list.block24()?.to_vec());
        list.block16()?;
    }
    Ok(chain)
}

/// Maps a TLS signature scheme to the algorithm it names.
fn scheme(value: u16) -> Result<SignatureKind> {
    Ok(match value {
        0x0403 => SignatureKind::EcdsaSha256,
        0x0503 => SignatureKind::EcdsaSha384,
        0x0804 => SignatureKind::RsaPssSha256,
        0x0805 => SignatureKind::RsaPssSha384,
        0x0806 => SignatureKind::RsaPssSha512,
        _ => bail!(Unsupported, "the server signed with scheme {value:#06x}"),
    })
}

/// Builds the message a `CertificateSignature` signature covers.
fn signature_message(transcript: &Sum) -> Vec<u8> {
    let mut message = vec![0x20; 64];
    message.extend_from_slice(SIGNATURE_CONTEXT);
    message.push(0);
    message.extend_from_slice(transcript);
    message
}

/// Builds the message a client `CertificateSignature` signature covers.
fn client_signature_message(transcript: &Sum) -> Vec<u8> {
    let mut message = vec![0x20; 64];
    message.extend_from_slice(CLIENT_SIGNATURE_CONTEXT);
    message.push(0);
    message.extend_from_slice(transcript);
    message
}

/// Reads whether an initial CertificateRequest accepts the client identity.
pub(crate) fn certificate_request(
    body: &[u8],
    scheme: Option<u16>,
) -> Result<bool> {
    let mut reader = Reader::new(body);
    if !reader.block8()?.is_empty() {
        bail!(
            Unsupported,
            "the server requested a post-handshake identity"
        );
    }
    let mut extensions = Reader::new(reader.block16()?);
    if reader.remaining() != 0 {
        bail!(InvalidData, "the CertificateRequest has trailing data");
    }
    let mut signatures = None;
    while extensions.remaining() > 0 {
        let kind = extensions.short()?;
        let body = extensions.block16()?;
        if kind == 13 {
            if signatures.is_some() {
                bail!(
                    InvalidData,
                    "the CertificateRequest repeats signature algorithms"
                );
            }
            let mut body = Reader::new(body);
            let list = body.block16()?;
            if body.remaining() != 0 || list.len() % 2 != 0 || list.is_empty() {
                bail!(
                    InvalidData,
                    "the CertificateRequest signature list is malformed"
                );
            }
            signatures = Some(list.as_chunks::<2>().0.iter().any(|pair| {
                Some(u16::from_be_bytes([pair[0], pair[1]])) == scheme
            }));
        }
    }
    signatures.ok_or_else(|| {
        error!(
            InvalidData,
            "the CertificateRequest requires signature algorithms"
        )
    })
}

/// Sends a whole handshake message across bounded encrypted TLS records.
async fn send_handshake(
    fd: RawFd,
    client: &mut Protection,
    message: &[u8],
) -> Result<()> {
    for fragment in message.chunks(record::PLAINTEXT_MAX - 256) {
        client.send(fd, record::HANDSHAKE, fragment).await?;
    }
    Ok(())
}

/// Reads the trust bundle's certificates from the host.
async fn trust_roots() -> Result<Arc<Vec<Vec<u8>>>> {
    let bundle = crate::host::read(TRUST_BUNDLE).await?;
    Ok(Arc::new(x509::read_pem(&bundle)?))
}

/// Collects handshake messages out of protected records.
struct Flight {
    buffer: Vec<u8>,
    offset: usize,
}

impl Flight {
    /// Opens an empty collector.
    const fn new() -> Self {
        Self {
            buffer: Vec::new(),
            offset: 0,
        }
    }

    /// Reads a whole TLS 1.2 message before ChangeCipherSpec.
    async fn plain_next(&mut self, fd: RawFd) -> Result<(u8, Vec<u8>)> {
        loop {
            let rest = &self.buffer[self.offset..];
            if rest.len() >= 4 {
                let length = record::be24(&rest[1..4]);
                if rest.len() >= 4 + length {
                    let message = rest[..4 + length].to_vec();
                    self.offset += 4 + length;
                    return Ok((message[0], message));
                }
            }
            let (kind, body) = record::read_record(fd).await?;
            if kind != record::HANDSHAKE || body.len() > record::PLAINTEXT_MAX {
                bail!(InvalidData, "a record interrupts the TLS 1.2 handshake");
            }
            self.buffer.drain(..self.offset);
            self.offset = 0;
            self.buffer.extend_from_slice(&body);
        }
    }

    /// Reads the next whole handshake message.
    async fn next(
        &mut self,
        fd: RawFd,
        server: &mut Protection,
    ) -> Result<(u8, Vec<u8>)> {
        loop {
            let rest = &self.buffer[self.offset..];
            if rest.len() >= 4 {
                let length = record::be24(&rest[1..4]);
                if rest.len() >= 4 + length {
                    let message = rest[..4 + length].to_vec();
                    self.offset += 4 + length;
                    return Ok((message[0], message));
                }
            }
            let (kind, plaintext) = server.recv(fd).await?;
            if kind != record::HANDSHAKE {
                bail!(InvalidData, "a record interrupts the handshake");
            }
            self.buffer.drain(..self.offset);
            self.offset = 0;
            self.buffer.extend_from_slice(&plaintext);
        }
    }
}

/// Sends a complete TLS 1.2 message before its cipher state takes effect.
async fn send_plain(fd: RawFd, message: &[u8]) -> Result<()> {
    for fragment in message.chunks(record::PLAINTEXT_MAX) {
        record::write_record(fd, record::HANDSHAKE, fragment, false).await?;
    }
    Ok(())
}

/// Completes a full ECDHE TLS 1.2 exchange selected by the ServerHello.
#[allow(
    clippy::too_many_arguments,
    reason = "the exchange continues the ClientHello state these values carry"
)]
async fn connect12(
    fd: RawFd,
    host: &str,
    credentials: Option<&Credentials<'_>>,
    identity: Option<&Identity>,
    random: &[u8; 32],
    peer_random: &[u8],
    suite: u16,
    extended_master: bool,
    mut transcript: Vec<u8>,
    pending: Vec<u8>,
) -> Result<Session> {
    let roots = match credentials {
        Some(credentials) if !credentials.ca_pem.is_empty() => {
            Arc::new(x509::read_pem(credentials.ca_pem)?)
        }
        _ => trust_roots().await?,
    };
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let mut flight = Flight {
        buffer: pending,
        offset: 0,
    };
    let mut chain = Vec::new();
    let mut exchange = None;
    let mut requested_identity = false;
    let mut client_scheme = None;
    loop {
        let (kind, message) = flight.plain_next(fd).await?;
        let body = &message[4..];
        match kind {
            0 if body.is_empty() => continue,
            CERTIFICATE => {
                if !chain.is_empty() || exchange.is_some() || requested_identity
                {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 Certificate is out of order"
                    );
                }
                let mut reader = Reader::new(body);
                let mut list = Reader::new(reader.block24()?);
                if reader.remaining() != 0 {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 certificate list has trailing data"
                    );
                }
                while list.remaining() > 0 {
                    let certificate = list.block24()?;
                    if certificate.is_empty() {
                        bail!(InvalidData, "the TLS 1.2 certificate is empty");
                    }
                    chain.push(certificate.to_vec());
                }
                if chain.is_empty() {
                    bail!(
                        PermissionDenied,
                        "the server sent an empty certificate list"
                    );
                }
            }
            12 => {
                if chain.is_empty() || exchange.is_some() || requested_identity
                {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 ServerKeyExchange is out of order"
                    );
                }
                let leaf = x509::check_chain(&chain, &roots, host, now)?;
                let mut reader = Reader::new(body);
                if reader.byte()? != 3 {
                    bail!(
                        Unsupported,
                        "the server requires an explicit EC curve"
                    );
                }
                let group = reader.short()?;
                let peer = reader.block8()?;
                let parameter_end = reader.offset;
                let signature_scheme = reader.short()?;
                let signature = reader.block16()?;
                if reader.remaining() != 0 {
                    bail!(
                        InvalidData,
                        "the ServerKeyExchange has trailing data"
                    );
                }
                let kind = match (suite, signature_scheme) {
                    (ECDHE_RSA_AES_128_GCM, 0x0401) => {
                        SignatureKind::RsaPkcs1Sha256
                    }
                    (ECDHE_RSA_AES_128_GCM, 0x0501) => {
                        SignatureKind::RsaPkcs1Sha384
                    }
                    (ECDHE_RSA_AES_128_GCM, 0x0601) => {
                        SignatureKind::RsaPkcs1Sha512
                    }
                    (ECDHE_RSA_AES_128_GCM, 0x0804..=0x0806)
                    | (ECDHE_ECDSA_AES_128_GCM, 0x0403 | 0x0503) => {
                        scheme(signature_scheme)?
                    }
                    _ => bail!(
                        Unsupported,
                        "the server signature differs from its TLS 1.2 suite"
                    ),
                };
                let mut covered = Vec::with_capacity(64 + parameter_end);
                covered.extend_from_slice(random);
                covered.extend_from_slice(peer_random);
                covered.extend_from_slice(&body[..parameter_end]);
                leaf.check_signature(kind, &covered, signature)?;
                let mut seed = [0; 32];
                builtins::clock::fill_random(&mut seed).await?;
                let (public, shared) = match group {
                    X25519 => {
                        let peer: &[u8; 32] =
                            peer.try_into().map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the X25519 share has a wrong length"
                                )
                            })?;
                        let shared = x25519::scalar_mul(&seed, peer);
                        if x25519::is_zero(&shared) {
                            bail!(
                                PermissionDenied,
                                "the key exchange produced no secret"
                            );
                        }
                        (x25519::public_key(&seed).to_vec(), shared)
                    }
                    SECP256R1 => {
                        if peer.len() != 65 || peer[0] != 4 {
                            bail!(
                                InvalidData,
                                "the P-256 share requires an uncompressed point"
                            );
                        }
                        let peer =
                            PublicKey::from_sec1_bytes(peer).map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the server P-256 point is malformed"
                                )
                            })?;
                        let mut rng = ChaCha20Rng::from_seed(seed);
                        let private = EphemeralSecret::random(&mut rng);
                        let public = private
                            .public_key()
                            .to_encoded_point(false)
                            .as_bytes()
                            .to_vec();
                        let secret = private.diffie_hellman(&peer);
                        let mut shared = [0; 32];
                        shared.copy_from_slice(secret.raw_secret_bytes());
                        (public, shared)
                    }
                    _ => bail!(
                        Unsupported,
                        "the server selected another TLS 1.2 key group"
                    ),
                };
                exchange = Some((public, shared));
            }
            CERTIFICATE_REQUEST => {
                if exchange.is_none() || requested_identity {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 CertificateRequest is out of order"
                    );
                }
                let mut reader = Reader::new(body);
                let types = reader.block8()?;
                let schemes = reader.block16()?;
                let mut authorities = Reader::new(reader.block16()?);
                if types.is_empty()
                    || schemes.is_empty()
                    || schemes.len() % 2 != 0
                    || reader.remaining() != 0
                {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 CertificateRequest is malformed"
                    );
                }
                while authorities.remaining() > 0 {
                    if authorities.block16()?.is_empty() {
                        bail!(
                            InvalidData,
                            "the certificate authority name is empty"
                        );
                    }
                }
                client_scheme = identity.and_then(|identity| {
                    identity.signature_scheme12(types, schemes)
                });
                requested_identity = true;
            }
            14 => {
                if exchange.is_none()
                    || !body.is_empty()
                    || flight.offset != flight.buffer.len()
                {
                    bail!(
                        InvalidData,
                        "the TLS 1.2 ServerHelloDone is malformed"
                    );
                }
                transcript.extend_from_slice(&message);
                break;
            }
            _ => bail!(
                InvalidData,
                "the TLS 1.2 server sent message type {kind}"
            ),
        }
        transcript.extend_from_slice(&message);
    }
    if requested_identity {
        let certificate = match identity.filter(|_| client_scheme.is_some()) {
            Some(identity) => identity.certificate_message12()?,
            None => vec![CERTIFICATE, 0, 0, 3, 0, 0, 0],
        };
        send_plain(fd, &certificate).await?;
        transcript.extend_from_slice(&certificate);
    }
    let (public, shared) = exchange.ok_or_else(|| {
        error!(InvalidData, "the TLS 1.2 exchange requires a server key")
    })?;
    let length = u8::try_from(public.len())
        .ok()
        .filter(|length| *length < u8::MAX)
        .ok_or_else(|| {
            error!(InvalidData, "the key share exceeds its length field")
        })?;
    let mut message = vec![16, 0, 0, length + 1, length];
    message.extend_from_slice(&public);
    send_plain(fd, &message).await?;
    transcript.extend_from_slice(&message);

    let mut master = [0; 48];
    if extended_master {
        schedule::prf12(
            &shared,
            b"extended master secret",
            &schedule::sum(&transcript),
            &mut master,
        );
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(random);
        seed.extend_from_slice(peer_random);
        schedule::prf12(&shared, b"master secret", &seed, &mut master);
    }
    if let (Some(identity), Some(selected)) = (identity, client_scheme) {
        let mut seed = [0; 32];
        builtins::clock::fill_random(&mut seed).await?;
        let signature = identity.sign12(&transcript, seed, selected)?;
        let length = u16::try_from(signature.len()).map_err(|_| {
            error!(InvalidData, "the client signature is too large")
        })?;
        let mut message = vec![CERTIFICATE_SIGNATURE];
        message.extend_from_slice(&(u32::from(length) + 4).to_be_bytes()[1..]);
        message.extend_from_slice(&selected.to_be_bytes());
        message.extend_from_slice(&length.to_be_bytes());
        message.extend_from_slice(&signature);
        send_plain(fd, &message).await?;
        transcript.extend_from_slice(&message);
    }
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(peer_random);
    seed.extend_from_slice(random);
    let mut material = [0; 40];
    schedule::prf12(&master, b"key expansion", &seed, &mut material);
    let mut client = Protection::new_tls12(&material[..16], &material[32..36])?;
    let mut server = Protection::new_tls12(&material[16..32], &material[36..])?;
    record::write_record(fd, record::CHANGE_CIPHER_SPEC, &[1], false).await?;
    let mut message = vec![FINISHED, 0, 0, 12];
    let mut closing = [0; 12];
    schedule::prf12(
        &master,
        b"client finished",
        &schedule::sum(&transcript),
        &mut closing,
    );
    message.extend_from_slice(&closing);
    client.send(fd, record::HANDSHAKE, &message).await?;
    transcript.extend_from_slice(&message);

    let (kind, body) = record::read_record(fd).await?;
    if kind != record::CHANGE_CIPHER_SPEC || body != [1] {
        bail!(
            InvalidData,
            "the TLS 1.2 server requires ChangeCipherSpec before Finished"
        );
    }
    let mut flight = Flight::new();
    let (kind, message) = match flight.next(fd, &mut server).await {
        Ok(message) => message,
        Err(error) => {
            if *error.kind() == ErrorKind::PermissionDenied {
                let _ = client.send(fd, record::ALERT, &[2, 20]).await;
            }
            return Err(error);
        }
    };
    schedule::prf12(
        &master,
        b"server finished",
        &schedule::sum(&transcript),
        &mut closing,
    );
    if kind != FINISHED
        || message.get(4..) != Some(closing.as_slice())
        || flight.offset != flight.buffer.len()
    {
        let _ = client.send(fd, record::ALERT, &[2, 51]).await;
        bail!(PermissionDenied, "the TLS 1.2 server Finished is wrong");
    }
    Ok(Session { client, server })
}

/// Consumes the whole post handshake messages and reports a `KeyUpdate`.
///
/// A session ticket spans one or more records, so the bytes wait in
/// `pending` until their message is whole. RFC 8446 ends a record at a
/// `KeyUpdate`, so the record after it uses the next secret.
pub fn take_key_update(pending: &mut Vec<u8>) -> Result<Option<bool>> {
    let mut offset = 0;
    let mut requested = None;
    while let Some(header) = pending.get(offset..offset + 4) {
        let length = record::be24(&header[1..4]);
        if header[0] == KEY_UPDATE && length != 1 {
            bail!(InvalidData, "a KeyUpdate requires one request byte");
        }
        if pending.len() < offset + 4 + length {
            break;
        }
        if header[0] == KEY_UPDATE {
            if offset + 4 + length != pending.len() {
                bail!(InvalidData, "a KeyUpdate must end its record");
            }
            requested = Some(match pending[offset + 4] {
                0 => false,
                1 => true,
                _ => bail!(
                    InvalidData,
                    "a KeyUpdate request must be zero or one"
                ),
            });
        }
        offset += 4 + length;
    }
    pending.drain(..offset);
    if pending.len() > record::PLAINTEXT_MAX * 4 {
        bail!(InvalidData, "a post handshake message is too long");
    }
    Ok(requested)
}

/// Runs the handshake and returns the protected connection.
pub async fn connect(
    fd: RawFd,
    host: &str,
    credentials: Option<&Credentials<'_>>,
) -> Result<Session> {
    let identity = match credentials {
        Some(credentials) => {
            if credentials.ca_pem.len() > 1024 * 1024 {
                bail!(InvalidInput, "the explicit trust bundle is too large");
            }
            if credentials.client_cert_pem.is_empty()
                != credentials.client_key_pem.is_empty()
            {
                bail!(
                    InvalidInput,
                    "the client certificate and key must be paired"
                );
            }
            if credentials.client_cert_pem.is_empty() {
                None
            } else {
                Some(Identity::parse(
                    credentials.client_cert_pem,
                    credentials.client_key_pem,
                )?)
            }
        }
        None => None,
    };
    let mut seed = [0; 96];
    builtins::clock::fill_random(&mut seed).await?;
    let random: [u8; 32] = seed[..32].try_into().unwrap_or([0; 32]);
    let session: [u8; 32] = seed[32..64].try_into().unwrap_or([0; 32]);
    let private: [u8; 32] = seed[64..].try_into().unwrap_or([0; 32]);
    let mut share = x25519::public_key(&private).to_vec();
    let mut group = X25519;
    let mut p256_private = None;
    let mut retry_suite = None;

    let mut transcript =
        client_hello(&random, &session, group, &share, host, None)?;
    for (index, fragment) in
        transcript.chunks(record::PLAINTEXT_MAX).enumerate()
    {
        record::write_record(fd, record::HANDSHAKE, fragment, index == 0)
            .await?;
    }

    let (suite, shared) = loop {
        let (body, pending) = read_server_hello(fd).await?;
        let hello = match server_hello(&body[4..], &session) {
            Ok(hello) => hello,
            Err(error) => {
                if body.get(30..38).is_some_and(|suffix| {
                    suffix == b"DOWNGRD\x00" || suffix == b"DOWNGRD\x01"
                }) {
                    let _ = record::write_record(
                        fd,
                        record::ALERT,
                        &[2, 47],
                        false,
                    )
                    .await;
                }
                return Err(error);
            }
        };
        match hello {
            ServerHello::Tls12 {
                suite,
                random: peer_random,
                extended_master,
            } => {
                if retry_suite.is_some() {
                    bail!(
                        InvalidData,
                        "the server changed the retry TLS version"
                    );
                }
                transcript.extend_from_slice(&body);
                return connect12(
                    fd,
                    host,
                    credentials,
                    identity.as_ref(),
                    &random,
                    peer_random,
                    suite,
                    extended_master,
                    transcript,
                    pending,
                )
                .await;
            }
            ServerHello::Retry {
                suite,
                group: selected,
                cookie,
            } => {
                if !pending.is_empty() {
                    bail!(
                        InvalidData,
                        "the retry request has trailing messages"
                    );
                }
                if retry_suite.is_some() {
                    bail!(InvalidData, "the server repeated HelloRetryRequest");
                }
                retry_suite = Some(suite);
                if let Some(selected) = selected {
                    let mut seed = [0; 32];
                    builtins::clock::fill_random(&mut seed).await?;
                    let mut rng = ChaCha20Rng::from_seed(seed);
                    let secret = EphemeralSecret::random(&mut rng);
                    share = secret
                        .public_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec();
                    p256_private = Some(secret);
                    group = selected;
                }
                let next = client_hello(
                    &random, &session, group, &share, host, cookie,
                )?;
                let first = schedule::sum(&transcript);
                transcript.clear();
                transcript.extend_from_slice(&[254, 0, 0, 32]);
                transcript.extend_from_slice(&first);
                transcript.extend_from_slice(&body);
                transcript.extend_from_slice(&next);
                record::write_record(
                    fd,
                    record::CHANGE_CIPHER_SPEC,
                    &[1],
                    false,
                )
                .await?;
                for fragment in next.chunks(record::PLAINTEXT_MAX) {
                    record::write_record(
                        fd,
                        record::HANDSHAKE,
                        fragment,
                        false,
                    )
                    .await?;
                }
            }
            ServerHello::Ready {
                suite,
                group: selected,
                share: peer,
            } => {
                if !pending.is_empty() {
                    bail!(
                        InvalidData,
                        "the TLS 1.3 ServerHello has trailing messages"
                    );
                }
                if retry_suite.is_some_and(|previous| previous != suite) {
                    bail!(
                        InvalidData,
                        "the server changed the retry cipher suite"
                    );
                }
                if selected != group {
                    bail!(
                        InvalidData,
                        "the server selected a different key group"
                    );
                }
                let shared = match p256_private.as_ref() {
                    Some(private) => {
                        if peer.len() != 65 || peer[0] != 4 {
                            bail!(
                                InvalidData,
                                "the P-256 share requires an uncompressed point"
                            );
                        }
                        let peer =
                            PublicKey::from_sec1_bytes(peer).map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the server P-256 point is malformed"
                                )
                            })?;
                        let secret = private.diffie_hellman(&peer);
                        let mut shared = [0; 32];
                        shared.copy_from_slice(secret.raw_secret_bytes());
                        shared
                    }
                    None => {
                        let peer: &[u8; 32] =
                            peer.try_into().map_err(|_| {
                                error!(
                                    InvalidData,
                                    "the X25519 share has a wrong length"
                                )
                            })?;
                        let shared = x25519::scalar_mul(&private, peer);
                        if x25519::is_zero(&shared) {
                            bail!(
                                PermissionDenied,
                                "the key exchange produced no secret"
                            );
                        }
                        shared
                    }
                };
                transcript.extend_from_slice(&body);
                break (suite, shared);
            }
        }
    };

    let early = schedule::extract(&ZERO, &ZERO);
    let derived =
        schedule::derive_secret(&early, "derived", &schedule::sum(&[]));
    let handshake = schedule::extract(&derived, &shared);
    let hello = schedule::sum(&transcript);
    let client_secret =
        schedule::derive_secret(&handshake, "c hs traffic", &hello);
    let server_secret =
        schedule::derive_secret(&handshake, "s hs traffic", &hello);
    let mut client = Protection::new(&client_secret, suite)?;
    let mut server = Protection::new(&server_secret, suite)?;

    if retry_suite.is_none() {
        record::write_record(fd, record::CHANGE_CIPHER_SPEC, &[1], false)
            .await?;
    }

    let roots = match credentials {
        Some(credentials) if !credentials.ca_pem.is_empty() => {
            Arc::new(x509::read_pem(credentials.ca_pem)?)
        }
        _ => trust_roots().await?,
    };
    let now = builtins::clock::wall_clock_now().await?.as_second();
    let mut flight = Flight::new();
    let mut chain = Vec::new();
    let mut authenticated = false;
    let mut encrypted_extensions = false;
    let mut requested_identity = false;
    let mut send_identity = false;
    loop {
        let (kind, message) = flight.next(fd, &mut server).await?;
        match kind {
            ENCRYPTED_EXTENSIONS => {
                if encrypted_extensions {
                    bail!(
                        InvalidData,
                        "the server repeated EncryptedExtensions"
                    );
                }
                encrypted_extensions = true;
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE_REQUEST => {
                if !encrypted_extensions
                    || requested_identity
                    || !chain.is_empty()
                {
                    bail!(
                        InvalidData,
                        "the CertificateRequest is out of order"
                    );
                }
                send_identity = certificate_request(
                    &message[4..],
                    identity.as_ref().map(Identity::signature_scheme),
                )?;
                requested_identity = true;
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE => {
                if !encrypted_extensions || !chain.is_empty() {
                    bail!(
                        InvalidData,
                        "the server Certificate is out of order"
                    );
                }
                chain = certificate_chain(&message[4..])?;
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE_SIGNATURE => {
                if chain.is_empty() || authenticated {
                    bail!(
                        InvalidData,
                        "the server CertificateVerify is out of order"
                    );
                }
                let leaf = x509::check_chain(&chain, &roots, host, now)?;
                let mut reader = Reader::new(&message[4..]);
                let kind = scheme(reader.short()?)?;
                let signature = reader.block16()?;
                let covered = signature_message(&schedule::sum(&transcript));
                leaf.check_signature(kind, &covered, signature)?;
                authenticated = true;
                transcript.extend_from_slice(&message);
            }
            FINISHED => {
                if !authenticated {
                    bail!(PermissionDenied, "the server never authenticated");
                }
                let expected = schedule::finished_data(
                    &server_secret,
                    &schedule::sum(&transcript),
                );
                if message.get(4..) != Some(expected.as_slice()) {
                    bail!(PermissionDenied, "the server Finished is wrong");
                }
                transcript.extend_from_slice(&message);
                break;
            }
            kind => bail!(InvalidData, "the server sent message type {kind}"),
        }
    }

    let closing = schedule::sum(&transcript);
    if requested_identity {
        if let Some(identity) = identity.as_ref().filter(|_| send_identity) {
            let certificate = identity.certificate_message()?;
            send_handshake(fd, &mut client, &certificate).await?;
            transcript.extend_from_slice(&certificate);

            let covered = client_signature_message(&schedule::sum(&transcript));
            let mut seed = [0; 32];
            builtins::clock::fill_random(&mut seed).await?;
            let signature = identity.sign(&covered, seed)?;
            let length = u16::try_from(signature.len()).map_err(|_| {
                error!(InvalidData, "the client signature is too large")
            })?;
            let body_length = 4_u32 + u32::from(length);
            let mut inspection = vec![CERTIFICATE_SIGNATURE];
            inspection.extend_from_slice(&body_length.to_be_bytes()[1..]);
            inspection
                .extend_from_slice(&identity.signature_scheme().to_be_bytes());
            inspection.extend_from_slice(&length.to_be_bytes());
            inspection.extend_from_slice(&signature);
            send_handshake(fd, &mut client, &inspection).await?;
            transcript.extend_from_slice(&inspection);
        } else {
            let certificate = [CERTIFICATE, 0, 0, 4, 0, 0, 0, 0];
            send_handshake(fd, &mut client, &certificate).await?;
            transcript.extend_from_slice(&certificate);
        }
    }
    let client_finished =
        schedule::finished_data(&client_secret, &schedule::sum(&transcript));
    let mut finished = Vec::with_capacity(4 + client_finished.len());
    finished.push(FINISHED);
    let length = u8::try_from(client_finished.len()).map_err(|_| {
        error!(InvalidData, "the Finished data exceeds its length field")
    })?;
    finished.extend_from_slice(&[0, 0, length]);
    finished.extend_from_slice(&client_finished);
    client.send(fd, record::HANDSHAKE, &finished).await?;

    let derived =
        schedule::derive_secret(&handshake, "derived", &schedule::sum(&[]));
    let master = schedule::extract(&derived, &ZERO);
    let client = Protection::new(
        &schedule::derive_secret(&master, "c ap traffic", &closing),
        suite,
    )?;
    let server = Protection::new(
        &schedule::derive_secret(&master, "s ap traffic", &closing),
        suite,
    )?;
    Ok(Session { client, server })
}
