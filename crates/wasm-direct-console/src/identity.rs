//! Native UUIDs and reproducible, domain-separated resource identities.
use alloc::{format, string::String};
use sha2::{Digest, Sha256};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는 경우
// 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한 물리적
// 값들을 활용해 재현가능한 UUID 를 사용하라."
pub fn native(value: &str) -> Option<String> {
    let value = value.trim().trim_matches(['{', '}']);
    let compact: String = value.chars().filter(|ch| *ch != '-').collect();
    if compact.len() != 32
        || !compact.bytes().all(|byte| byte.is_ascii_hexdigit())
        || compact.bytes().all(|byte| byte == b'0')
        || compact.bytes().all(|byte| matches!(byte, b'f' | b'F'))
    {
        return None;
    }
    let compact = compact.to_ascii_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &compact[..8],
        &compact[8..12],
        &compact[12..16],
        &compact[16..20],
        &compact[20..]
    ))
}

// RFC 9562 UUIDv8 retains the version and variant bits. Length-prefixed
// hardware components prevent ambiguous concatenations across resource kinds.
pub fn hardware(kind: &str, components: &[&str]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"wasm-direct/resource/uuid/v1");
    for component in core::iter::once(kind).chain(components.iter().copied()) {
        digest.update((component.len() as u64).to_be_bytes());
        digest.update(component.as_bytes());
    }
    let mut bytes = digest.finalize();
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}
