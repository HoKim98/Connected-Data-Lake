//! The elements of a DER encoding (ITU-T X.690).

mod consts;

use core::ops::Deref;

use wasm_direct_core::{error::bail, result::Result};

use self::consts::{BYTE_BITS, LONG, SIZE_BYTES};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The elements of a DER encoding in their order, such as the fields of a
/// certificate: each element holds its tag, the count of its contents in the
/// shortest form, and the contents.
#[derive(Copy, Clone, Debug)]
pub struct Der<'a> {
    bytes: &'a [u8],
}

impl<'a> Der<'a> {
    // 교시: "쿠버네티스와의 통신 자체는 내가 기존에 말한 방식 그대로, 프로세스
    // 생성 없이 한다."
    /// The elements of the encoding `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Reads the next element, of the tag `tag`, and answers its contents.
    pub fn read(&mut self, tag: u8) -> Result<Self> {
        self.split(tag).map(|(_, contents)| Self::new(contents))
    }

    /// Reads the next element, of the tag `tag`, and answers the whole
    /// element, its tag and its count included, such as the signed part of a
    /// certificate.
    pub fn read_element(&mut self, tag: u8) -> Result<Self> {
        self.split(tag).map(|(element, _)| Self::new(element))
    }

    /// Reads the next element when it holds the tag `tag`, such as an
    /// OPTIONAL or a DEFAULT field, and answers its contents; any other next
    /// tag and the end of the encoding answer `None` and keep the elements.
    pub fn read_optional(&mut self, tag: u8) -> Result<Option<Self>> {
        match self.bytes.first() {
            Some(first) if *first == tag => self.read(tag).map(Some),
            _ => Ok(None),
        }
    }

    /// Reads the next element, of the tag `tag`, and answers the whole element
    /// and its contents. A foreign tag, an indefinite count, a count beyond
    /// its shortest form and a count over four bytes answer invalid data; an
    /// encoding cut short answers an unexpected end.
    fn split(&mut self, tag: u8) -> Result<(&'a [u8], &'a [u8])> {
        let [first, second, rest @ ..] = self.bytes else {
            bail!(UnexpectedEof, "a DER element up to the end of its encoding");
        };
        if *first != tag {
            bail!(InvalidData, "the DER tag {first:#x} in place of {tag:#x}");
        }
        let (count, rest) = if second & LONG == u8::MIN {
            (usize::from(*second), rest)
        } else {
            let sizes = usize::from(second & !LONG);
            if sizes == usize::MIN || sizes > SIZE_BYTES {
                bail!(InvalidData, "a DER count of {sizes} bytes");
            }
            let Some((size, rest)) = rest.split_at_checked(sizes) else {
                bail!(UnexpectedEof, "a DER count up to the end of its bytes");
            };
            let count = size.iter().fold(usize::MIN, |count, byte| {
                count << BYTE_BITS | usize::from(*byte)
            });
            if count < usize::from(LONG) || size.first() == Some(&u8::MIN) {
                bail!(InvalidData, "a DER count beyond its shortest form");
            }
            (count, rest)
        };
        let Some((contents, rest)) = rest.split_at_checked(count) else {
            bail!(UnexpectedEof, "DER contents up to the end of their count");
        };
        let (element, _) = self.bytes.split_at(self.bytes.len() - rest.len());
        self.bytes = rest;
        Ok((element, contents))
    }
}

impl Deref for Der<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::error::ErrorKind;

    use super::Der;

    #[test]
    fn elements_of_encodings() {
        let sequence = [0x30, 0x07, 0x02, 0x01, 0x05, 0x04, 0x02, 0xff, 0x00];
        let mut outer = Der::new(&sequence);
        let mut fields = outer.read(0x30).unwrap();
        assert!(outer.is_empty());
        assert_eq!(fields.read_optional(0xa0).unwrap().map(|_| ()), None);
        assert_eq!(*fields.read(0x02).unwrap(), [0x05]);
        assert_eq!(*fields.read_optional(0x04).unwrap().unwrap(), [0xff, 0]);
        assert_eq!(fields.read_optional(0x04).unwrap().map(|_| ()), None);
        assert!(fields.is_empty());
        let cut = Der::new(&[0xa0, 0x05]).read_optional(0xa0).map(|_| ());
        assert_eq!(
            cut.map_err(|error| *error.kind()),
            Err(ErrorKind::UnexpectedEof)
        );
        let mut whole = Der::new(&sequence);
        assert_eq!(*whole.read_element(0x30).unwrap(), sequence);
        assert!(whole.is_empty());
        let mut long = Vec::from([0x04, 0x81, 0x80]);
        long.resize(0x83, 0x2a);
        let mut longer = Vec::from([0x04, 0x82, 0x01, 0x00]);
        longer.resize(0x104, 0x2a);
        for (bytes, answer) in [
            (long.as_slice(), Ok(0x80)),
            (&longer, Ok(0x100)),
            (&[0x04, 0x00], Ok(0)),
            (&[0x02, 0x01, 0x05], Err(ErrorKind::InvalidData)),
            (&[0x04, 0x80, 0x00, 0x00], Err(ErrorKind::InvalidData)),
            (&[0x04, 0x81, 0x05, 0x2a], Err(ErrorKind::InvalidData)),
            (&[0x04, 0x82, 0x00, 0x85], Err(ErrorKind::InvalidData)),
            (&[0x04, 0x85, 1, 0, 0, 0, 0], Err(ErrorKind::InvalidData)),
            (&[], Err(ErrorKind::UnexpectedEof)),
            (&[0x04], Err(ErrorKind::UnexpectedEof)),
            (&[0x04, 0x82, 0x01], Err(ErrorKind::UnexpectedEof)),
            (&[0x04, 0x05, 0x01, 0x02], Err(ErrorKind::UnexpectedEof)),
        ] {
            let mut der = Der::new(bytes);
            let contents = der.read(0x04).map(|contents| contents.len());
            assert_eq!(contents.map_err(|error| *error.kind()), answer);
        }
    }
}
