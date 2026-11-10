//! Wall-clock instants, their RFC 3339 text and the age kubectl prints, plus
//! object uids from the runtime's random source.

use alloc::{format, string::String};
use core::fmt::Write;

use wasm_direct_core::{builtins, result::Result};

pub(crate) use crate::consts::clock::ALPHABET;

/// One instant in Unix milliseconds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(pub i64);

impl Instant {
    /// The wall clock.
    pub async fn now() -> Result<Self> {
        let now = builtins::clock::wall_clock_now().await?;
        Ok(Self(now.as_millisecond()))
    }

    /// Whole seconds.
    pub const fn secs(self) -> i64 {
        self.0.div_euclid(1000)
    }

    /// The instant `secs` seconds later.
    pub const fn plus_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs.saturating_mul(1000)))
    }

    /// RFC 3339 with whole seconds (`metav1.Time`).
    pub fn time(self) -> String {
        match jiff::Timestamp::from_second(self.secs()) {
            Ok(stamp) => format!("{stamp}"),
            Err(_) => String::new(),
        }
    }

    /// RFC 3339 with microseconds (`metav1.MicroTime`).
    pub fn micro(self) -> String {
        match jiff::Timestamp::from_millisecond(self.0) {
            Ok(stamp) => format!("{stamp:.6}"),
            Err(_) => String::new(),
        }
    }

    /// Reads RFC 3339 text.
    pub fn parse(text: &str) -> Option<Self> {
        let stamp: jiff::Timestamp = text.parse().ok()?;
        Some(Self(stamp.as_millisecond()))
    }

    /// Seconds from `self` to `later`.
    pub const fn secs_until(self, later: Self) -> i64 {
        later.0.saturating_sub(self.0).div_euclid(1000)
    }
}

/// The age text kubectl prints for a duration in seconds.
pub fn human(secs: i64) -> String {
    if secs < -1 {
        return String::from("<invalid>");
    }
    if secs < 0 {
        return String::from("0s");
    }
    if secs < 120 {
        return format!("{secs}s");
    }
    let minutes = secs / 60;
    if minutes < 10 {
        let rest = secs % 60;
        return if rest == 0 {
            format!("{minutes}m")
        } else {
            format!("{minutes}m{rest}s")
        };
    }
    if minutes < 180 {
        return format!("{minutes}m");
    }
    let hours = secs / 3600;
    if hours < 8 {
        let rest = minutes % 60;
        return if rest == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h{rest}m")
        };
    }
    if hours < 48 {
        return format!("{hours}h");
    }
    if hours < 24 * 8 {
        let rest = hours % 24;
        return if rest == 0 {
            format!("{}d", hours / 24)
        } else {
            format!("{}d{rest}h", hours / 24)
        };
    }
    if hours < 24 * 365 * 2 {
        return format!("{}d", hours / 24);
    }
    if hours < 24 * 365 * 8 {
        let rest = (hours / 24) % 365;
        return if rest == 0 {
            format!("{}y", hours / 24 / 365)
        } else {
            format!("{}y{rest}d", hours / 24 / 365)
        };
    }
    format!("{}y", hours / 24 / 365)
}

/// The age of an object stamped with `stamp` at `now`.
pub fn age(stamp: &str, now: Instant) -> String {
    match Instant::parse(stamp) {
        Some(then) => human(then.secs_until(now)),
        None => String::from("<unknown>"),
    }
}

/// A random RFC 4122 version 4 uid.
pub async fn uid() -> Result<String> {
    let mut bytes = [0u8; 16];
    builtins::clock::fill_random(&mut bytes).await?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        if let Err(error) = write!(text, "{byte:02x}") {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a byte: {error}"
            );
        }
    }
    Ok(text)
}

/// A random suffix of `len` characters from the alphabet Kubernetes uses for
/// `generateName` (consonants and digits free of look-alikes).
pub async fn suffix(len: usize) -> Result<String> {
    let mut bytes = [0u8; 16];
    builtins::clock::fill_random(&mut bytes).await?;
    let mut text = String::with_capacity(len);
    for byte in bytes.iter().take(len) {
        let index = usize::from(*byte) % ALPHABET.len();
        text.push(char::from(ALPHABET[index]));
    }
    Ok(text)
}
