//! The record protection of one direction of a TLS 1.3 connection (RFC 8446
//! clauses 5.2 and 5.3) under AES_128_GCM.

mod consts;

use alloc::vec::Vec;

use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    primitive::Primitive,
    result::Result,
};

use crate::schedule::Schedule;

use self::consts::{
    APPLICATION_DATA, HEADER, IV, IV_LABEL, KEY, KEY_LABEL, LEGACY_VERSION,
    SECRET, TYPE,
};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// One direction of the record protection of a TLS 1.3 connection: the
/// AES_128_GCM key and IV of a traffic secret and the sequence number of the
/// next record.
pub struct Record {
    iv: [u8; IV],
    key: LessSafeKey,
    sequence: u64,
}

impl Record {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// The record protection of the traffic secret `secret`, at sequence
    /// number zero.
    pub fn new(secret: &[u8; SECRET]) -> Result<Self> {
        let key: [u8; KEY] = Schedule::expand(secret, KEY_LABEL)?;
        let key = UnboundKey::new(&AES_128_GCM, &key)
            .map_err(|_| ErrorKind::InvalidInput)?;
        Ok(Self {
            iv: Schedule::expand(secret, IV_LABEL)?,
            key: LessSafeKey::new(key),
            sequence: u64::MIN,
        })
    }

    /// Opens the protected record `record`, its header and its body, in
    /// place and answers its content type and its contents, the zero padding
    /// left behind. A record that fails its tag or holds zero content type
    /// answers invalid data; a record under five bytes answers an unexpected
    /// end.
    pub fn open<'b>(&mut self, record: &'b mut [u8]) -> Result<(u8, &'b [u8])> {
        let Some((header, body)) = record.split_at_mut_checked(HEADER) else {
            bail!(UnexpectedEof, "a TLS record up to the end of its header");
        };
        let nonce = self.nonce()?;
        let inner = self
            .key
            .open_in_place(nonce, Aad::from(&*header), body)
            .map_err(|_| ErrorKind::InvalidData)?;
        let Some(end) = inner.iter().rposition(|byte| *byte != u8::MIN) else {
            bail!(InvalidData, "a TLS record of zero content type");
        };
        let (contents, kind) = inner.split_at(end);
        Ok((kind[usize::MIN], contents))
    }

    /// Seals the contents `contents` of the content type `kind` into one
    /// protected record: its header, its encrypted TLSInnerPlaintext and its
    /// tag. Contents over 65,518 bytes answer invalid input.
    pub fn seal(&mut self, kind: u8, contents: &[u8]) -> Result<Vec<u8>> {
        let body = contents.len() + TYPE + AES_128_GCM.tag_len();
        let length = body.try_to_u16().ok_or(ErrorKind::InvalidInput)?;
        let mut record = Vec::with_capacity(HEADER + body);
        record.push(APPLICATION_DATA);
        record.extend_from_slice(&LEGACY_VERSION);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(contents);
        record.push(kind);
        let nonce = self.nonce()?;
        let (header, inner) = record.split_at_mut(HEADER);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&*header), inner)
            .map_err(|_| ErrorKind::InvalidInput)?;
        record.extend_from_slice(tag.as_ref());
        Ok(record)
    }

    /// The nonce of the next record, its IV with the sequence number in the
    /// last eight bytes by exclusive or, and the sequence number after it.
    fn nonce(&mut self) -> Result<Nonce> {
        let mut nonce = self.iv;
        let sequence = self.sequence.to_be_bytes();
        let at = IV - sequence.len();
        for (byte, number) in nonce[at..].iter_mut().zip(sequence) {
            *byte ^= number;
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(ErrorKind::InvalidInput)?;
        Ok(Nonce::assume_unique_for_key(nonce))
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::error::ErrorKind;

    use super::Record;

    #[test]
    fn records_of_a_direction() {
        let secret = [0x2a; 32];
        let mut sender = Record::new(&secret).unwrap();
        let mut receiver = Record::new(&secret).unwrap();
        let mut first = sender.seal(22, b"handshake\0").unwrap();
        let mut second = sender.seal(23, b"").unwrap();
        assert_eq!(first[..5], [23, 0x03, 0x03, 0x00, 0x1b]);
        assert_eq!(first.len(), 5 + 10 + 1 + 16);
        let opened = receiver.open(&mut first).unwrap();
        assert_eq!(opened, (22, b"handshake\0".as_slice()));
        assert_eq!(receiver.open(&mut second).unwrap(), (23, b"".as_slice()));
        let mut padded = sender.seal(0, b"").unwrap();
        let mut tampered = sender.seal(23, b"tampered").unwrap();
        tampered[5] ^= 0x01;
        let mut header = sender.seal(23, b"header").unwrap();
        header[4] ^= 0x01;
        sender.seal(23, b"skipped").unwrap();
        let mut after = sender.seal(23, b"after").unwrap();
        let invalid = Err(ErrorKind::InvalidData);
        for record in [&mut padded, &mut tampered, &mut header, &mut after] {
            let opened = receiver.open(record).map(|_| ());
            assert_eq!(opened.map_err(|error| *error.kind()), invalid);
        }
        let short = receiver.open(&mut [23, 0x03, 0x03, 0x00]).map(|_| ());
        let cut = Err(ErrorKind::UnexpectedEof);
        assert_eq!(short.map_err(|error| *error.kind()), cut);
        let over = sender.seal(23, &[0x2a; 65_519]).map(|_| ());
        let input = Err(ErrorKind::InvalidInput);
        assert_eq!(over.map_err(|error| *error.kind()), input);
        assert_eq!(sender.seal(23, &[0x2a; 65_518]).unwrap().len(), 65_540);
    }
}
