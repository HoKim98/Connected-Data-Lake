//! Wall-clock time, civil dates and random tokens.

use alloc::string::String;
use core::fmt::Write;

use wasm_direct_core::{builtins, result::Result};

use crate::consts::clock::DIGITS;

pub(crate) async fn micros() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_microsecond())
}

/// Writes bytes as lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

pub(crate) async fn token() -> Result<String> {
    let mut random = [0u8; 16];
    builtins::clock::fill_random(&mut random).await?;
    Ok(hex(&random))
}

/// Returns `YYYY-MM-DD` and `HHMMSS` for epoch microseconds in UTC.
pub(crate) fn civil(micros: i64) -> (String, String) {
    let seconds = micros.div_euclid(1_000_000);
    let days = seconds.div_euclid(86_400);
    let clock = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524
        - day_of_era / 146_096)
        / 365;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let mut date = String::new();
    if let Err(error) = write!(date, "{year:04}-{month:02}-{day:02}") {
        ::wasm_direct_core::tracing::warn!(
            "failed to format a clock date: {error}"
        );
    }
    let mut time = String::new();
    if let Err(error) = write!(
        time,
        "{:02}{:02}{:02}",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60
    ) {
        ::wasm_direct_core::tracing::warn!(
            "failed to format a clock time: {error}"
        );
    }
    (date, time)
}
