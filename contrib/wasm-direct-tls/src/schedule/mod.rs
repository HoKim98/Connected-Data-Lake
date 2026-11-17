//! The TLS 1.3 key schedule (RFC 8446 clause 7.1) of the cipher suite
//! TLS_AES_128_GCM_SHA256 on a key exchange without a pre-shared key.

mod consts;

use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use wasm_direct_core::{
    digest::{SHA256, digest},
    error::{ErrorKind, bail},
    primitive::Primitive,
    result::Result,
};

use self::consts::{DERIVED, PREFIX, SECRET};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The key schedule of a TLS 1.3 connection: the secret of its current
/// stage, the handshake secret first and the master secret after it.
pub struct Schedule {
    secret: Prk,
}

impl Schedule {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// The handshake stage of a key exchange that shared the secret `shared`:
    /// HKDF-Extract of `shared` under the derived secret of the early secret
    /// of zero bytes.
    pub fn new(shared: &[u8]) -> Result<Self> {
        let zero = [u8::MIN; SECRET];
        let early = Salt::new(HKDF_SHA256, &zero).extract(&zero);
        Self { secret: early }.extract(shared)
    }

    /// Answers HKDF-Expand-Label of the traffic secret `secret` under the
    /// label `label` with an empty context, `N` bytes: its key (`b"key"`), its
    /// IV (`b"iv"`) and its Finished key (`b"finished"`).
    pub fn expand<const N: usize>(
        secret: &[u8; SECRET],
        label: &[u8],
    ) -> Result<[u8; N]> {
        let secret = Prk::new_less_safe(HKDF_SHA256, secret);
        Self { secret }.label(label, &[])
    }

    /// The master stage after this handshake stage: HKDF-Extract of zero
    /// bytes under the derived secret of this stage.
    pub fn next(&self) -> Result<Self> {
        self.extract(&[u8::MIN; SECRET])
    }

    /// Answers Derive-Secret of this stage: the traffic secret of the label
    /// `label` (`b"c hs traffic"`, `b"s hs traffic"`, `b"c ap traffic"`,
    /// `b"s ap traffic"`) over the SHA-256 of the transcript `transcript`.
    pub fn traffic(
        &self,
        label: &[u8],
        transcript: &[u8],
    ) -> Result<[u8; SECRET]> {
        self.label(label, transcript)
    }

    /// The stage after this one: HKDF-Extract of `input` under the derived
    /// secret of this stage.
    fn extract(&self, input: &[u8]) -> Result<Self> {
        let empty = digest(&SHA256, &[]);
        let derived: [u8; SECRET] = self.label(DERIVED, empty.as_ref())?;
        let secret = Salt::new(HKDF_SHA256, &derived).extract(input);
        Ok(Self { secret })
    }

    /// HKDF-Expand-Label of this stage under the label `label` and the
    /// context `context`, `N` bytes. A label over 249 bytes, a context over
    /// 255 bytes and an output over 255 SHA-256 blocks answer invalid input.
    fn label<const N: usize>(
        &self,
        label: &[u8],
        context: &[u8],
    ) -> Result<[u8; N]> {
        let length = N.try_to_u16().ok_or(ErrorKind::InvalidInput)?;
        let labels = PREFIX.len() + label.len();
        let labels = labels.try_to_u8().ok_or(ErrorKind::InvalidInput)?;
        let contexts =
            context.len().try_to_u8().ok_or(ErrorKind::InvalidInput)?;
        let info = [
            &length.to_be_bytes()[..],
            &[labels],
            PREFIX,
            label,
            &[contexts],
            context,
        ];
        let mut bytes = [u8::MIN; N];
        let okm = self.secret.expand(&info, Length(N));
        if okm.and_then(|okm| okm.fill(&mut bytes)).is_err() {
            bail!(InvalidInput, "an HKDF output over 255 SHA-256 blocks");
        }
        Ok(bytes)
    }
}

/// The byte count of an HKDF output.
struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::error::ErrorKind;

    use super::Schedule;

    // The SHA-256 of two transcripts, the shared secret and the traffic
    // secrets, keys and IVs OpenSSL derived for one TLS_AES_128_GCM_SHA256
    // handshake.
    const CLIENT_APPLICATION: [u8; 32] = *b"\
        \xc1\x4a\x6d\x79\x76\xd8\x10\x2b\x5a\x0c\x99\x51\x49\x3f\xee\x87\
        \xdc\xaf\xf8\x2c\x24\xca\xb2\x14\xe8\xbe\x71\xa8\x20\x6d\xbd\xa5";
    const CLIENT_APPLICATION_IV: [u8; 12] = *b"\
        \xb8\x09\x29\xe8\xd0\x2c\x70\xf6\x11\x62\xed\x6b";
    const CLIENT_APPLICATION_KEY: [u8; 16] = *b"\
        \xcc\x9f\x5f\x98\x0b\x5f\x10\x30\x6c\xba\xd7\xbe\x98\xd7\x57\x2e";
    const CLIENT_HANDSHAKE: [u8; 32] = *b"\
        \x61\x7b\x35\x07\x6b\x9d\x0e\x08\xcf\x73\x1d\x94\xa8\x66\x14\x78\
        \x41\x09\xef\x25\x55\x51\x92\x1d\xd4\x6e\x04\x01\x35\xcf\x46\xab";
    const CLIENT_HANDSHAKE_IV: [u8; 12] = *b"\
        \xff\xf7\x5d\xf5\xad\x35\xd5\xcb\x3c\x53\xf3\xa9";
    const CLIENT_HANDSHAKE_KEY: [u8; 16] = *b"\
        \x62\xd0\xdd\x00\xf6\x96\x19\xd3\xb8\x19\x3a\xb4\xa0\x95\x85\xa7";
    const FULL: [u8; 32] = *b"\
        \x75\x1a\x3d\x4a\x14\xdf\xab\xeb\x68\xe9\x2c\xa5\x91\x8e\x24\x08\
        \xb9\xbc\xb0\x74\x89\x82\xec\x9c\x32\x30\xac\x30\xbb\xeb\x23\xe2";
    const SERVER_APPLICATION: [u8; 32] = *b"\
        \x2c\x90\x77\x38\xd3\xf8\x37\x02\xd1\xe4\x59\x8f\x48\x48\x53\x1d\
        \x9f\x93\x65\x49\x1b\x9f\x7f\x52\xc8\x22\x29\x0d\x4c\x23\x21\x92";
    const SERVER_APPLICATION_IV: [u8; 12] = *b"\
        \x0d\xb2\x8f\x98\x85\x86\xa1\xb7\xe4\xd5\xc6\x9c";
    const SERVER_APPLICATION_KEY: [u8; 16] = *b"\
        \x0c\xb2\x95\x62\xd8\xd8\x8f\x48\xb0\x2c\xbf\xbe\xd7\xe6\x2b\xb3";
    const SERVER_HANDSHAKE: [u8; 32] = *b"\
        \xfc\xf7\xdf\xe6\x4f\xa2\xc0\x4f\x62\x35\x38\x7f\x43\x4e\x01\x42\
        \x23\x36\xd9\xc0\x39\xde\x68\x47\xa0\xb9\xdd\xcf\x29\xa8\x87\x59";
    const SERVER_HANDSHAKE_IV: [u8; 12] = *b"\
        \xde\x83\xa7\x3e\x9d\x81\x4b\x04\xc4\x8b\x78\x09";
    const SERVER_HANDSHAKE_KEY: [u8; 16] = *b"\
        \x04\x67\xf3\x16\xa8\x05\xb8\xc4\x97\xee\x67\x04\x7b\xbc\xbc\x54";
    const SHARED: [u8; 32] = *b"\
        \xe7\xb8\xfe\xf8\x90\x3b\x52\x0c\xb9\xa1\x89\x71\xb6\x9d\xd4\x5d\
        \xca\x53\xce\x2f\x12\xbf\x3b\xef\x93\x15\xe3\x12\x71\xdf\x4b\x40";
    const START: [u8; 32] = *b"\
        \xec\x14\x7a\x06\xde\xa3\xc8\x84\x6c\x02\xb2\x23\x8e\x41\xbd\xdc\
        \x9d\x89\xf9\xae\xa1\x7b\x5e\xfd\x4d\x74\x82\xaf\x75\x88\x1c\x0a";

    #[test]
    fn stages_of_a_handshake() {
        let handshake = Schedule::new(&SHARED).unwrap();
        let master = handshake.next().unwrap();
        for (stage, transcript, label, secret, key, iv) in [
            (
                &handshake,
                START,
                b"c hs traffic",
                CLIENT_HANDSHAKE,
                CLIENT_HANDSHAKE_KEY,
                CLIENT_HANDSHAKE_IV,
            ),
            (
                &handshake,
                START,
                b"s hs traffic",
                SERVER_HANDSHAKE,
                SERVER_HANDSHAKE_KEY,
                SERVER_HANDSHAKE_IV,
            ),
            (
                &master,
                FULL,
                b"c ap traffic",
                CLIENT_APPLICATION,
                CLIENT_APPLICATION_KEY,
                CLIENT_APPLICATION_IV,
            ),
            (
                &master,
                FULL,
                b"s ap traffic",
                SERVER_APPLICATION,
                SERVER_APPLICATION_KEY,
                SERVER_APPLICATION_IV,
            ),
        ] {
            let traffic = stage.traffic(label, &transcript).unwrap();
            assert_eq!(traffic, secret);
            assert_eq!(Schedule::expand(&traffic, b"key").unwrap(), key);
            assert_eq!(Schedule::expand(&traffic, b"iv").unwrap(), iv);
        }
        let finished = Schedule::expand::<32>(&CLIENT_HANDSHAKE, b"finished");
        assert_ne!(finished.unwrap(), CLIENT_HANDSHAKE);
        let invalid = Err(ErrorKind::InvalidInput);
        let long = Schedule::expand::<16>(&CLIENT_HANDSHAKE, &[0x61; 250]);
        assert_eq!(long.map(|_| ()).map_err(|error| *error.kind()), invalid);
        let over = Schedule::expand::<8161>(&CLIENT_HANDSHAKE, b"key");
        assert_eq!(over.map(|_| ()).map_err(|error| *error.kind()), invalid);
        let full = Schedule::expand::<8160>(&CLIENT_HANDSHAKE, b"key");
        assert_eq!(full.map(|_| ()).map_err(|error| *error.kind()), Ok(()));
        let context = handshake.traffic(b"c hs traffic", &[0x61; 256]);
        assert_eq!(context.map(|_| ()).map_err(|error| *error.kind()), invalid);
    }
}
