//! The defined name of a file store.

mod consts;

use core::ops::Deref;

use wasm_direct_core::{error::ErrorKind, result::Result};

use self::consts::{
    CURRENT, NAME_LIMIT, NUL, PARENT, SEGMENT_LIMIT, SEPARATOR,
};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// A defined name: up to 4,096 bytes of name segments joined by a slash,
/// each segment holding 1 to 240 nonzero bytes other than a single dot and
/// two dots. The name of zero bytes stands for the top directory.
pub struct Name<'a> {
    text: &'a str,
}

impl<'a> Name<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes `text` as a defined name, and answers an invalid input for a
    /// name outside the defined set.
    pub fn new(text: &'a str) -> Result<Self> {
        let segment = |segment: &str| {
            (1..=SEGMENT_LIMIT).contains(&segment.len())
                && segment != CURRENT
                && segment != PARENT
                && !segment.contains(NUL)
        };
        if text.len() <= NAME_LIMIT
            && (text.is_empty() || text.split(SEPARATOR).all(segment))
        {
            Ok(Self { text })
        } else {
            Err(ErrorKind::InvalidInput.into())
        }
    }

    /// Answers the name segments in order; the top directory holds zero
    /// segments.
    pub fn segments(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.text.split_terminator(SEPARATOR)
    }
}

impl Deref for Name<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        self.text
    }
}

#[cfg(test)]
mod cases {
    use super::Name;

    #[test]
    fn defined_names() {
        let segment = [b'a'; 240];
        let segment = core::str::from_utf8(&segment).unwrap();
        for text in ["", "a", "a/b", ".a/..b", "a./b..", segment] {
            assert_eq!(&*Name::new(text).unwrap(), text);
        }
    }

    #[test]
    fn names_outside_the_defined_set() {
        let segment = [b'a'; 241];
        let segment = core::str::from_utf8(&segment).unwrap();
        for text in [
            "/", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\0b",
            segment,
        ] {
            assert!(Name::new(text).is_err());
        }
    }

    #[test]
    fn segments() {
        assert_eq!(Name::new("").unwrap().segments().count(), 0);
        assert!(Name::new("a/bc/d").unwrap().segments().eq(["a", "bc", "d"]));
    }

    #[test]
    fn name_limit() {
        let mut bytes = [b'a'; 4_097];
        for slash in bytes.iter_mut().skip(1).step_by(2) {
            *slash = b'/';
        }
        let text = core::str::from_utf8(&bytes).unwrap();
        assert!(Name::new(&text[..4_095]).is_ok());
        assert!(Name::new(text).is_err());
    }
}
