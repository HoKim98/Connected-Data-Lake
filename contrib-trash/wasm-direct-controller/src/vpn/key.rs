use super::consts::{KEY_BYTES, KEY_HEX_BYTES};
use alloc::string::String;
use serde::{Deserialize, Deserializer, Serializer};
use wasm_direct_core::{error::ErrorKind, result::Result};

pub(super) fn decode(value: &str) -> Result<[u8; KEY_BYTES]> {
    if value.len() != KEY_HEX_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut key = [0; KEY_BYTES];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| ErrorKind::InvalidData)?;
    }
    Ok(key)
}

pub(super) fn serialize<S: Serializer>(
    key: &[u8; KEY_BYTES],
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&wasm_direct_fs::hex(key))
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<[u8; KEY_BYTES], D::Error> {
    decode(&String::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}

pub(super) mod optional {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        key: &Option<[u8; KEY_BYTES]>,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        match key {
            Some(key) => serializer.serialize_some(&wasm_direct_fs::hex(key)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Option<[u8; KEY_BYTES]>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| decode(&value).map_err(serde::de::Error::custom))
            .transpose()
    }
}
