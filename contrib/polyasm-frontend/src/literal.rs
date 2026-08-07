extern crate alloc;

use alloc::string::String;

use polyasm::SourceLanguage;
use wasm_direct_core::{error::bail, result::Result};

use crate::ast::{FloatLiteral, IntegerLiteral, ScalarType};

/// Parses one Rust, C, or C++ integer literal without host dependencies.
pub(crate) fn parse(
    text: &str,
    language: SourceLanguage,
) -> Result<IntegerLiteral> {
    let bytes = text.as_bytes();
    let (base, prefix) = if bytes.starts_with(b"0b") || bytes.starts_with(b"0B")
    {
        (2_u64, 2)
    } else if bytes.starts_with(b"0o") || bytes.starts_with(b"0O") {
        (8, 2)
    } else if bytes.starts_with(b"0x") || bytes.starts_with(b"0X") {
        (16, 2)
    } else if language != SourceLanguage::Rust
        && bytes.len() > 1
        && bytes[0] == b'0'
        && bytes[1].is_ascii_digit()
    {
        (8, 1)
    } else {
        (10, 0)
    };

    let mut cursor = prefix;
    let mut digits = 0;
    let mut value = 0_u64;
    while let Some(&byte) = bytes.get(cursor) {
        if byte == b'_' {
            cursor += 1;
            continue;
        }
        let Some(digit) = digit(byte) else {
            break;
        };
        if u64::from(digit) >= base {
            break;
        }
        value = value
            .checked_mul(base)
            .and_then(|value| value.checked_add(u64::from(digit)))
            .ok_or_else(|| {
                wasm_direct_core::error::error!(
                    InvalidInput,
                    "integer literal overflows u64"
                )
            })?;
        cursor += 1;
        digits += 1;
    }
    if digits == 0 {
        bail!(InvalidInput, "integer literal has no digits")
    }

    let suffix = text[cursor..].trim_start_matches('_');
    let ty = match language {
        SourceLanguage::Rust => match suffix {
            "" => None,
            "i32" => Some(ScalarType::I32),
            "i64" => Some(ScalarType::I64),
            "u32" => Some(ScalarType::U32),
            "u64" => Some(ScalarType::U64),
            _ => bail!(InvalidInput, "unsupported Rust integer suffix"),
        },
        SourceLanguage::C | SourceLanguage::Cpp => {
            if suffix.is_empty() {
                None
            } else if suffix.eq_ignore_ascii_case("u") {
                Some(ScalarType::U32)
            } else if suffix.eq_ignore_ascii_case("l")
                || suffix.eq_ignore_ascii_case("ll")
            {
                Some(ScalarType::I64)
            } else if suffix.eq_ignore_ascii_case("ul")
                || suffix.eq_ignore_ascii_case("lu")
                || suffix.eq_ignore_ascii_case("ull")
                || suffix.eq_ignore_ascii_case("llu")
            {
                Some(ScalarType::U64)
            } else {
                bail!(InvalidInput, "unsupported C integer suffix")
            }
        }
    };
    Ok(IntegerLiteral { ty, value })
}

/// Parses and validates one decimal floating-point literal.
pub(crate) fn parse_float(
    text: &str,
    language: SourceLanguage,
) -> Result<FloatLiteral> {
    let (number, ty) = match language {
        SourceLanguage::Rust if text.ends_with("f32") => {
            (&text[..text.len() - 3], Some(ScalarType::F32))
        }
        SourceLanguage::Rust if text.ends_with("f64") => {
            (&text[..text.len() - 3], Some(ScalarType::F64))
        }
        SourceLanguage::Rust => (text, None),
        SourceLanguage::C | SourceLanguage::Cpp
            if text.ends_with('f') || text.ends_with('F') =>
        {
            (&text[..text.len() - 1], Some(ScalarType::F32))
        }
        SourceLanguage::C | SourceLanguage::Cpp
            if text.ends_with('l') || text.ends_with('L') =>
        {
            bail!(InvalidInput, "long double literals are unsupported")
        }
        SourceLanguage::C | SourceLanguage::Cpp => {
            (text, Some(ScalarType::F64))
        }
    };
    let mut normalized = String::new();
    normalized
        .try_reserve(number.len())
        .map_err(|_| wasm_direct_core::error::error!(OutOfMemory))?;
    normalized.extend(number.chars().filter(|character| *character != '_'));
    let valid = match ty {
        Some(ScalarType::F32) => normalized
            .parse::<f32>()
            .is_ok_and(|value| value.is_finite()),
        Some(ScalarType::F64) | None => normalized
            .parse::<f64>()
            .is_ok_and(|value| value.is_finite()),
        Some(_) => false,
    };
    if !valid {
        bail!(InvalidInput, "invalid or non-finite floating-point literal")
    }
    Ok(FloatLiteral {
        text: normalized,
        ty,
    })
}

#[inline]
const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;

    use crate::ast::ScalarType;

    use super::parse;

    #[test]
    fn language_bases_and_suffixes_are_normalized() {
        assert_eq!(
            parse("0xff_u64", SourceLanguage::Rust).unwrap().ty,
            Some(ScalarType::U64)
        );
        assert_eq!(parse("077", SourceLanguage::C).unwrap().value, 63);
        assert_eq!(
            parse("42ULL", SourceLanguage::Cpp).unwrap().ty,
            Some(ScalarType::U64)
        );
        assert_eq!(
            super::parse_float("1.25f32", SourceLanguage::Rust)
                .unwrap()
                .ty,
            Some(ScalarType::F32)
        );
        assert_eq!(
            super::parse_float("2e3", SourceLanguage::C).unwrap().ty,
            Some(ScalarType::F64)
        );
    }
}
