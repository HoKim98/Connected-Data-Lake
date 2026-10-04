//! The BER subset SNMPv2c messages use: definite lengths, INTEGER, OCTET
//! STRING, NULL, OBJECT IDENTIFIER, SEQUENCE, the SMI application types and
//! the context-tagged PDUs and exceptions.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{cmp::Ordering, fmt};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, result::Result};

pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OBJECT_IDENTIFIER: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;
pub const IP_ADDRESS: u8 = 0x40;
pub const COUNTER32: u8 = 0x41;
pub const GAUGE32: u8 = 0x42;
pub const TIMETICKS: u8 = 0x43;
pub const OPAQUE: u8 = 0x44;
pub const COUNTER64: u8 = 0x46;
pub const NO_SUCH_OBJECT: u8 = 0x80;
pub const NO_SUCH_INSTANCE: u8 = 0x81;
pub const END_OF_MIB_VIEW: u8 = 0x82;

/// An object identifier.
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Oid(pub Vec<u32>);

impl PartialOrd for Oid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Oid {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl From<Oid> for String {
    fn from(oid: Oid) -> Self {
        oid.to_string()
    }
}

impl TryFrom<String> for Oid {
    type Error = wasm_direct_core::error::Error;

    fn try_from(text: String) -> Result<Self> {
        Self::parse(&text)
    }
}

impl Oid {
    /// Parses dotted text, with or without a leading dot.
    pub fn parse(text: &str) -> Result<Self> {
        let mut arcs = Vec::new();
        for arc in text.trim_start_matches('.').split('.') {
            match arc.parse() {
                Ok(arc) => arcs.push(arc),
                Err(_) => bail!(InvalidInput, "OID {text} carries the arc {arc}"),
            }
        }
        if arcs.len() < 2 {
            bail!(InvalidInput, "OID {text} names fewer than two arcs");
        }
        Ok(Self(arcs))
    }

    /// Builds an identifier from a constant arc list.
    pub fn of(arcs: &[u32]) -> Self {
        Self(arcs.to_vec())
    }

    /// Answers whether `self` lies in the subtree of `root`.
    pub fn starts_with(&self, root: &Self) -> bool {
        self.0.starts_with(&root.0)
    }

    /// The arcs after `root`, when `self` lies in its subtree.
    pub fn suffix(&self, root: &Self) -> Option<&[u32]> {
        self.0.strip_prefix(root.0.as_slice())
    }

    /// Appends arcs.
    pub fn child(&self, arcs: &[u32]) -> Self {
        let mut out = self.0.clone();
        out.extend_from_slice(arcs);
        Self(out)
    }
}

/// One variable binding value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    Other(u8, Vec<u8>),
}

impl Value {
    /// Answers whether the value marks the end of a walk or a missing object.
    pub const fn is_exception(&self) -> bool {
        matches!(
            self,
            Self::NoSuchObject | Self::NoSuchInstance | Self::EndOfMibView
        )
    }

    /// The value as an unsigned number.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => u64::try_from(*value).ok(),
            Self::Counter32(value) | Self::Gauge32(value) | Self::TimeTicks(value) => {
                Some((*value).into())
            }
            Self::Counter64(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as a signed number.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            other => other.as_u64().and_then(|value| i64::try_from(value).ok()),
        }
    }

    /// The value as raw octets.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::OctetString(bytes) | Self::Opaque(bytes) => Some(bytes),
            Self::IpAddress(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The value as text, lossy for octets outside UTF-8.
    pub fn as_text(&self) -> Option<String> {
        self.as_bytes().map(|bytes| {
            String::from_utf8_lossy(bytes)
                .trim_end_matches('\0')
                .to_string()
        })
    }
}

/// Appends one element: its tag, its definite length and its body.
pub fn put(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = body.len().to_be_bytes();
    let skip = len.iter().take_while(|&&byte| byte == 0).count();
    match &len[skip..] {
        [] => out.push(0),
        [short] if *short < 0x80 => out.push(*short),
        long => {
            out.push(0x80 | u8::try_from(long.len()).unwrap_or(0x7f));
            out.extend_from_slice(long);
        }
    }
    out.extend_from_slice(body);
}

/// One element as a new buffer.
pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    put(&mut out, tag, body);
    out
}

/// An INTEGER in its shortest two's-complement form.
pub fn integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start + 1 < bytes.len() {
        let (head, sign) = (bytes[start], bytes[start + 1] & 0x80);
        if (head == 0 && sign == 0) || (head == 0xff && sign != 0) {
            start += 1;
        } else {
            break;
        }
    }
    tlv(INTEGER, &bytes[start..])
}

/// An OBJECT IDENTIFIER element.
pub fn oid(value: &Oid) -> Vec<u8> {
    let mut body = Vec::new();
    let arcs = &value.0;
    let first = arcs.first().copied().unwrap_or(0);
    let second = arcs.get(1).copied().unwrap_or(0);
    let head = u64::from(first) * 40 + u64::from(second);
    for arc in core::iter::once(head).chain(arcs.iter().skip(2).map(|arc| u64::from(*arc))) {
        let mut groups = [0u8; 10];
        let mut count = 0;
        let mut rest = arc;
        loop {
            groups[count] = rest.to_le_bytes()[0] & 0x7f;
            count += 1;
            rest >>= 7;
            if rest == 0 {
                break;
            }
        }
        for index in (0..count).rev() {
            body.push(groups[index] | if index == 0 { 0 } else { 0x80 });
        }
    }
    tlv(OBJECT_IDENTIFIER, &body)
}

/// Splits one element off the front: its tag, its body and the rest.
pub fn take(bytes: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let [tag, first, rest @ ..] = bytes else {
        bail!(InvalidData, "BER element shorter than its header")
    };
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(*first), rest)
    } else {
        let Some((digits, rest)) = rest.split_at_checked(usize::from(first & 0x7f)) else {
            bail!(InvalidData, "BER length past the message")
        };
        let len = digits
            .iter()
            .fold(0usize, |len, digit| (len << 8) | usize::from(*digit));
        (len, rest)
    };
    let Some((body, rest)) = rest.split_at_checked(len) else {
        bail!(InvalidData, "BER body past the message")
    };
    Ok((*tag, body, rest))
}

/// Takes one element and requires its tag.
pub fn expect(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8])> {
    let (found, body, rest) = take(bytes)?;
    if found != tag {
        bail!(InvalidData, "BER tag {found:#04x} where {tag:#04x} belongs");
    }
    Ok((body, rest))
}

pub fn signed(body: &[u8]) -> i64 {
    let negative = body.first().is_some_and(|byte| byte & 0x80 != 0);
    body.iter()
        .fold(if negative { -1 } else { 0 }, |acc, byte| (acc << 8) | i64::from(*byte))
}

pub fn unsigned(body: &[u8]) -> u64 {
    body.iter().fold(0, |acc, byte| (acc << 8) | u64::from(*byte))
}

fn unsigned32(body: &[u8]) -> u32 {
    u32::try_from(unsigned(body) & u64::from(u32::MAX)).unwrap_or(u32::MAX)
}

/// Decodes the body of an OBJECT IDENTIFIER.
pub fn decode_oid(body: &[u8]) -> Oid {
    let mut arcs = Vec::with_capacity(body.len() + 1);
    let mut value = 0u64;
    let mut first = true;
    for byte in body {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if first {
                let (head, second) = match value {
                    0..40 => (0, value),
                    40..80 => (1, value - 40),
                    _ => (2, value - 80),
                };
                arcs.push(head);
                arcs.push(u32::try_from(second).unwrap_or(u32::MAX));
                first = false;
            } else {
                arcs.push(u32::try_from(value).unwrap_or(u32::MAX));
            }
            value = 0;
        }
    }
    Oid(arcs)
}

/// Decodes one value element.
pub fn decode_value(tag: u8, body: &[u8]) -> Value {
    match tag {
        INTEGER => Value::Integer(signed(body)),
        OCTET_STRING => Value::OctetString(body.to_vec()),
        NULL => Value::Null,
        OBJECT_IDENTIFIER => Value::Oid(decode_oid(body)),
        IP_ADDRESS => match <[u8; 4]>::try_from(body) {
            Ok(octets) => Value::IpAddress(octets),
            Err(_) => Value::Other(tag, body.to_vec()),
        },
        COUNTER32 => Value::Counter32(unsigned32(body)),
        GAUGE32 => Value::Gauge32(unsigned32(body)),
        TIMETICKS => Value::TimeTicks(unsigned32(body)),
        OPAQUE => Value::Opaque(body.to_vec()),
        COUNTER64 => Value::Counter64(unsigned(body)),
        NO_SUCH_OBJECT => Value::NoSuchObject,
        NO_SUCH_INSTANCE => Value::NoSuchInstance,
        END_OF_MIB_VIEW => Value::EndOfMibView,
        other => Value::Other(other, body.to_vec()),
    }
}
