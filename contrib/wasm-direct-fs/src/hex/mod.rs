//! The lowercase hexadecimal text of bytes.

mod consts;

use alloc::string::String;
use core::ops::Deref;

use self::consts::{DIGITS, HIGH, LOW};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The lowercase hexadecimal text of bytes, as the object key and the batch
/// token hold it: two digits for each byte, the digit of bits 07:04 first.
pub struct Hex {
    text: String,
}

impl Hex {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the text of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let digits = bytes.iter().flat_map(|byte| [byte >> HIGH, byte & LOW]);
        let text = digits.map(|digit| char::from(DIGITS[usize::from(digit)]));
        Self {
            text: text.collect(),
        }
    }
}

impl Deref for Hex {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod cases {
    use super::Hex;

    #[test]
    fn digits_of_bytes() {
        for (bytes, text) in [
            (b"".as_slice(), ""),
            (b"\x00\x0f\xa5\xff".as_slice(), "000fa5ff"),
            (&[227, 176, 196], "e3b0c4"),
        ] {
            assert_eq!(&*Hex::of(bytes), text);
        }
    }
}
