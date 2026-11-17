//! The ClientHello and the ServerHello of a TLS 1.3 connection (RFC 8446
//! clauses 4.1.2 and 4.1.3) with one x25519 key share.

mod consts;

use alloc::vec::Vec;
use core::ops::Deref;

use ring::{
    agreement::{
        EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral,
    },
    rand::SystemRandom,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    primitive::U64Primitive,
    result::Result,
};

use crate::schedule::Schedule;

use self::consts::{
    CIPHER_SUITE, CLIENT_HELLO, COMPRESSION, HOST_NAME, KEY_SHARE,
    LEGACY_VERSION, NULL, RANDOM, SCHEMES, SERVER_HELLO, SERVER_NAME,
    SIGNATURE_ALGORITHMS, SUPPORTED_GROUPS, SUPPORTED_VERSIONS, TLS13, U8, U16,
    U24, X25519_GROUP,
};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The ClientHello of a TLS 1.3 connection with the x25519 key behind its key
/// share: TLS 1.3 alone, TLS_AES_128_GCM_SHA256 alone, the signature schemes
/// rsa_pss_rsae_sha256 and rsa_pkcs1_sha256, and the server name.
pub struct Hello {
    key: EphemeralPrivateKey,
    message: Vec<u8>,
}

impl Hello {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// The ClientHello handshake message toward the server `host`, its random
    /// filled through eDMA. A host over 65,459 bytes answers invalid input.
    pub async fn new(host: &str) -> Result<Self> {
        let mut random = [u8::MIN; RANDOM];
        builtins::clock::fill_random(&mut random).await?;
        let key = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| ErrorKind::InvalidInput)?;
        let share = key
            .compute_public_key()
            .map_err(|_| ErrorKind::InvalidInput)?;
        let name = prefixed(U16, &[host.as_bytes()])?;
        let entry = prefixed(U16, &[share.as_ref()])?;
        let mut extensions = Vec::new();
        for (extension, data) in [
            (SERVER_NAME, prefixed(U16, &[&[HOST_NAME], &name])?),
            (SUPPORTED_GROUPS, prefixed(U16, &[&X25519_GROUP])?),
            (SIGNATURE_ALGORITHMS, prefixed(U16, &[&SCHEMES])?),
            (SUPPORTED_VERSIONS, prefixed(U8, &[&TLS13])?),
            (KEY_SHARE, prefixed(U16, &[&X25519_GROUP, &entry])?),
        ] {
            extensions.extend_from_slice(&extension);
            extensions.extend(prefixed(U16, &[&data])?);
        }
        let body = prefixed(
            U24,
            &[
                &LEGACY_VERSION,
                &random,
                &prefixed(U8, &[])?,
                &prefixed(U16, &[&CIPHER_SUITE])?,
                &COMPRESSION,
                &prefixed(U16, &[&extensions])?,
            ],
        )?;
        let message = [&[CLIENT_HELLO][..], body.as_slice()].concat();
        Ok(Self { key, message })
    }

    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the handshake stage of the key schedule of the ServerHello
    /// handshake message `message`: the x25519 secret its key share and this
    /// key share agree on. A ServerHello outside TLS 1.3, x25519 and
    /// TLS_AES_128_GCM_SHA256, with a session echo, bytes behind it or a key
    /// share of zero agreement answers invalid data; a cut one answers an
    /// unexpected end.
    pub fn accept(self, message: &[u8]) -> Result<Schedule> {
        let mut message = message;
        let kind = *fixed::<U8>(&mut message)?;
        let mut body = vector(&mut message, U24)?;
        let version = *fixed::<U16>(&mut body)?;
        fixed::<RANDOM>(&mut body)?;
        let session = vector(&mut body, U8)?;
        let suite = *fixed::<U16>(&mut body)?;
        let compression = *fixed::<U8>(&mut body)?;
        let mut extensions = vector(&mut body, U16)?;
        let (mut supported, mut share) = (false, None);
        while !extensions.is_empty() {
            let extension = *fixed::<U16>(&mut extensions)?;
            let mut data = vector(&mut extensions, U16)?;
            match extension {
                KEY_SHARE => {
                    let group = *fixed::<U16>(&mut data)?;
                    share = Some((group, vector(&mut data, U16)?));
                }
                SUPPORTED_VERSIONS => supported = data == TLS13,
                _ => {}
            }
        }
        let Some((X25519_GROUP, key)) = share else {
            bail!(InvalidData, "a ServerHello holding zero x25519 key shares");
        };
        if kind != [SERVER_HELLO]
            || version != LEGACY_VERSION
            || !session.is_empty()
            || suite != CIPHER_SUITE
            || compression != NULL
            || !supported
            || !body.is_empty()
            || !message.is_empty()
        {
            bail!(InvalidData, "a ServerHello outside TLS 1.3");
        }
        let peer = UnparsedPublicKey::new(&X25519, key);
        agree_ephemeral(self.key, &peer, Schedule::new)
            .map_err(|_| ErrorKind::InvalidData)?
    }
}

impl Deref for Hello {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.message
    }
}

/// Takes the next `N` bytes of `bytes`. Bytes short of `N` answer an
/// unexpected end.
fn fixed<'b, const N: usize>(bytes: &mut &'b [u8]) -> Result<&'b [u8; N]> {
    let Some((head, rest)) = (*bytes).split_first_chunk::<N>() else {
        bail!(UnexpectedEof, "a TLS field of {N} bytes");
    };
    *bytes = rest;
    Ok(head)
}

/// The vector of the parts `parts` behind their length in `width` bytes. A
/// length over `width` bytes answers invalid input.
fn prefixed(width: usize, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let length = len.to_u64().to_be_bytes();
    let (high, low) = length.split_at(length.len() - width);
    if high.iter().any(|byte| *byte != u8::MIN) {
        bail!(
            InvalidInput,
            "a TLS vector of {len} bytes over {width} bytes"
        );
    }
    Ok([low, parts.concat().as_slice()].concat())
}

/// Takes the next vector of `bytes` behind its length in `width` bytes. A
/// vector cut short answers an unexpected end.
fn vector<'b>(bytes: &mut &'b [u8], width: usize) -> Result<&'b [u8]> {
    let Some((length, rest)) = (*bytes).split_at_checked(width) else {
        bail!(UnexpectedEof, "a TLS vector length of {width} bytes");
    };
    let len = length
        .iter()
        .fold(usize::MIN, |len, byte| len << u8::BITS | usize::from(*byte));
    let Some((contents, rest)) = rest.split_at_checked(len) else {
        bail!(UnexpectedEof, "a TLS vector of {len} bytes");
    };
    *bytes = rest;
    Ok(contents)
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use ring::{
        agreement::{
            EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral,
        },
        rand::SystemRandom,
    };
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, error::ErrorKind,
    };

    use crate::schedule::Schedule;

    use super::Hello;

    // The ClientHello toward relay.mobilex.kr from its legacy session id up to
    // the key bytes of its key share.
    const MIDDLE: [u8; 69] = *b"\
        \x00\x00\x02\x13\x01\x01\x00\x00\x5c\
        \x00\x00\x00\x15\x00\x13\x00\x00\x10relay.mobilex.kr\
        \x00\x0a\x00\x04\x00\x02\x00\x1d\
        \x00\x0d\x00\x06\x00\x04\x08\x04\x04\x01\
        \x00\x2b\x00\x03\x02\x03\x04\
        \x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20";

    /// The ServerHello of the x25519 key `key` with a zero random.
    fn server_hello(key: &[u8]) -> Vec<u8> {
        let head = [0x02, 0x00, 0x00, 0x56, 0x03, 0x03];
        let tail = *b"\x00\x13\x01\x00\x00\x2e\x00\x2b\x00\x02\x03\x04\
            \x00\x33\x00\x24\x00\x1d\x00\x20";
        [&head[..], &[0; 32], &tail, key].concat()
    }

    #[test]
    fn hellos_of_a_handshake() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let hello = Hello::new("relay.mobilex.kr").await.unwrap();
            assert_eq!(hello.len(), 139);
            assert_eq!(hello[..6], [0x01, 0x00, 0x00, 0x87, 0x03, 0x03]);
            assert_eq!(hello[38..107], MIDDLE);
            let random = SystemRandom::new();
            let server = EphemeralPrivateKey::generate(&X25519, &random);
            let server = server.unwrap();
            let share = server.compute_public_key().unwrap();
            let message = server_hello(share.as_ref());
            let peer = UnparsedPublicKey::new(&X25519, &hello[107..]);
            let expected = agree_ephemeral(server, &peer, Schedule::new);
            let expected = expected.unwrap().unwrap();
            let schedule = hello.accept(&message).unwrap();
            for label in [b"c hs traffic", b"s hs traffic"] {
                let traffic = schedule.traffic(label, &[0x2a; 32]).unwrap();
                let other = expected.traffic(label, &[0x2a; 32]).unwrap();
                assert_eq!(traffic, other);
            }
            let mut echo = message.clone();
            echo[3] = 0x57;
            echo[38] = 1;
            echo.insert(39, 0x2a);
            let mut cases = Vec::new();
            for (at, bytes) in [
                (0, &[0x01][..]),
                (39, &[0x13, 0x02][..]),
                (44, &[0x01][..]),
                (48, &[0x03, 0x03][..]),
                (54, &[0x00, 0x17][..]),
                (58, &[0; 32][..]),
            ] {
                let mut changed = message.clone();
                changed[at..at + bytes.len()].copy_from_slice(bytes);
                cases.push((changed, ErrorKind::InvalidData));
            }
            cases.push((echo, ErrorKind::InvalidData));
            let trailing = [&message[..], &[0][..]].concat();
            cases.push((trailing, ErrorKind::InvalidData));
            cases.push((message[..89].to_vec(), ErrorKind::UnexpectedEof));
            for (message, kind) in cases {
                let hello = Hello::new("relay.mobilex.kr").await.unwrap();
                let answer = hello.accept(&message).map(|_| ());
                assert_eq!(answer.map_err(|error| *error.kind()), Err(kind));
            }
            let host = "a".repeat(65_460);
            let answer = Hello::new(&host).await.map(|_| ());
            let input = Err(ErrorKind::InvalidInput);
            assert_eq!(answer.map_err(|error| *error.kind()), input);
            let host = "a".repeat(65_459);
            assert!(Hello::new(&host).await.is_ok());
        });
    }
}
