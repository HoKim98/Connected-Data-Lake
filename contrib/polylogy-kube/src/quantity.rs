//! `resource.Quantity` text as integers.
//!
//! A quantity is a decimal number with an optional SI suffix (`n`, `u`, `m`,
//! `k`, `M`, `G`, `T`, `P`, `E`), binary suffix (`Ki` … `Ei`) or decimal
//! exponent (`e3`, `E-2`). [`milli`] answers it in thousandths, the unit a
//! CPU request is counted in; [`units`] rounds it up to whole units, the unit
//! memory, storage and extended resources are counted in.

use alloc::{format, string::String};

use serde_json::Value;

/// The quantity in thousandths of a unit.
pub fn milli(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let split = text
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || matches!(c, '.' | '+' | '-')))
        .map_or(text.len(), |(index, _)| index);
    let (number, suffix) = text.split_at(split);
    let (mantissa, mut scale) = decimal(number)?;
    let mut binary: i64 = 1;
    match suffix {
        "" => {}
        "n" => scale -= 9,
        "u" => scale -= 6,
        "m" => scale -= 3,
        "k" => scale += 3,
        "M" => scale += 6,
        "G" => scale += 9,
        "T" => scale += 12,
        "P" => scale += 15,
        "E" => scale += 18,
        "Ki" => binary = 1 << 10,
        "Mi" => binary = 1 << 20,
        "Gi" => binary = 1 << 30,
        "Ti" => binary = 1 << 40,
        "Pi" => binary = 1 << 50,
        "Ei" => binary = 1 << 60,
        exponent if exponent.starts_with(['e', 'E']) => {
            scale += exponent[1..].parse::<i32>().ok()?;
        }
        _ => return None,
    }
    // thousandths
    scale += 3;
    let mut value = mantissa.checked_mul(binary)?;
    if scale >= 0 {
        for _ in 0..scale {
            value = value.checked_mul(10)?;
        }
    } else {
        let mut divisor: i64 = 1;
        for _ in 0..(-scale) {
            divisor = divisor.checked_mul(10)?;
        }
        // round toward positive infinity, as Kubernetes rounds a quantity up
        // to the smallest unit it keeps
        value = value.div_euclid(divisor)
            + i64::from(value.rem_euclid(divisor) != 0);
    }
    Some(value)
}

/// The quantity in whole units, rounded up.
pub fn units(text: &str) -> Option<i64> {
    let milli = milli(text)?;
    Some(milli.div_euclid(1000) + i64::from(milli.rem_euclid(1000) != 0))
}

/// The quantity of a JSON value (a string or a number).
pub fn milli_of(value: &Value) -> Option<i64> {
    match value {
        Value::String(text) => milli(text),
        Value::Number(number) => milli(&format!("{number}")),
        _ => None,
    }
}

/// The text of a quantity of whole units.
pub fn text_units(units: i64) -> String {
    format!("{units}")
}

/// The text of a CPU quantity in thousandths.
pub fn text_milli(milli: i64) -> String {
    if milli % 1000 == 0 {
        format!("{}", milli / 1000)
    } else {
        format!("{milli}m")
    }
}

/// A decimal number as (mantissa, power of ten).
fn decimal(number: &str) -> Option<(i64, i32)> {
    let (negative, digits) = match number.as_bytes().first()? {
        b'-' => (true, &number[1..]),
        b'+' => (false, &number[1..]),
        _ => (false, number),
    };
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut mantissa: i64 = 0;
    for byte in whole.bytes().chain(fraction.bytes()) {
        if !byte.is_ascii_digit() {
            return None;
        }
        mantissa = mantissa
            .checked_mul(10)?
            .checked_add(i64::from(byte - b'0'))?;
    }
    let scale = -i32::try_from(fraction.len()).ok()?;
    Some((if negative { -mantissa } else { mantissa }, scale))
}
