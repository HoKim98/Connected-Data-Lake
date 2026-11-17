//! The DER blocks of a PEM text (RFC 7468).

mod consts;

use alloc::vec::Vec;
use core::ops::Deref;

use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_http::base64::{Engine, engine::general_purpose};

use self::consts::{BEGIN, END, NEWLINE};

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
/// The DER blocks of a PEM text in text order, such as the certificates of a
/// certificate authority bundle: the base64 lines between each BEGIN line and
/// its END line, decoded.
pub struct Pem {
    blocks: Vec<Vec<u8>>,
}

impl Pem {
    // 교시: "wasm-direct-core, wasm-direct-http 를 쓰지 않고 니놈 새끼들이
    // 감히 지좆대로 구현을 쳐 해서 코드가 씨발 개판이 돼가는 모습을 더는
    // 보고있을 수 없다."
    /// Decodes the PEM text `text`. Text outside the blocks passes; a text cut
    /// short inside a block answers an unexpected end, and a block outside
    /// standard padded base64 answers invalid data.
    pub fn decode(text: &[u8]) -> Result<Self> {
        let mut blocks = Vec::new();
        let mut symbols = None;
        for line in text.split(|byte| *byte == NEWLINE) {
            let line = line.trim_ascii();
            if line.starts_with(BEGIN) {
                symbols = Some(Vec::new());
            } else if line.starts_with(END)
                && let Some(block) = symbols.take()
            {
                match general_purpose::STANDARD.decode(block) {
                    Ok(block) => blocks.push(block),
                    Err(_) => bail!(InvalidData, "a PEM block outside base64"),
                }
            } else if let Some(symbols) = &mut symbols {
                symbols.extend_from_slice(line);
            }
        }
        if symbols.is_some() {
            bail!(UnexpectedEof, "a PEM block up to the end of its text");
        }
        Ok(Self { blocks })
    }
}

impl Deref for Pem {
    type Target = [Vec<u8>];

    fn deref(&self) -> &[Vec<u8>] {
        &self.blocks
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::error::ErrorKind;

    use super::Pem;

    #[test]
    fn blocks_of_texts() {
        let bundle = b"authority\n-----BEGIN CERTIFICATE-----\r\nTWFu\r\nTWE=\r\n\
            -----END CERTIFICATE-----\r\n-----BEGIN CERTIFICATE-----\n+/8=\n\
            -----END CERTIFICATE-----\n-----BEGIN KEY-----\nTQ==\n-----END KEY-----";
        let blocks = [b"ManMa".to_vec(), [0xfb, 0xff].to_vec(), b"M".to_vec()];
        for (text, answer) in [
            (bundle.as_slice(), Ok(blocks.to_vec())),
            (b"", Ok(Vec::new())),
            (b"-----END KEY-----\n", Ok(Vec::new())),
            (
                b"-----BEGIN KEY-----\nTW*u\n-----END KEY-----",
                Err(ErrorKind::InvalidData),
            ),
            (
                b"-----BEGIN KEY-----\nTWFuT\n-----END KEY-----",
                Err(ErrorKind::InvalidData),
            ),
            (
                b"-----BEGIN KEY-----\nTQ\n-----END KEY-----",
                Err(ErrorKind::InvalidData),
            ),
            (
                b"-----BEGIN KEY-----\nTWFu\n",
                Err(ErrorKind::UnexpectedEof),
            ),
        ] {
            let pem = Pem::decode(text).map(|pem| pem.to_vec());
            assert_eq!(pem.map_err(|error| *error.kind()), answer);
        }
    }
}
