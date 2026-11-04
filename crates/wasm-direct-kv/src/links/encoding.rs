use alloc::{borrow::Cow, string::String, vec::Vec};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, result::Result};

use super::consts;

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Internal batch bytes retain their exact JSON representation through the
// durable command and reply. The HTTP edge still receives every full value.
#[derive(Deserialize, Serialize)]
struct Packed {
    packed: String,
}

// 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록 실시간성을 보장해라."
// Encoding keeps the original request, absolute expiry and completed outcome.
// Small or incompressible values retain their existing direct representation.
pub fn encode(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() < consts::PACKED_MINIMUM
        || bytes.len() > consts::FRAME_BYTES
    {
        return Ok(bytes);
    }
    let packed = lz4_flex::block::compress_prepend_size(&bytes);
    let packed = serde_json::to_vec(&Packed {
        packed: STANDARD.encode(packed),
    })?;
    Ok(if packed.len() < bytes.len() {
        packed
    } else {
        bytes
    })
}

pub fn decode(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    if !bytes.starts_with(consts::PACKED_PREFIX) {
        return Ok(Cow::Borrowed(bytes));
    }
    let Packed { packed } = serde_json::from_slice(bytes)?;
    let packed = STANDARD
        .decode(packed)
        .map_err(|_| ErrorKind::InvalidData)?;
    let length = packed
        .get(..size_of::<u32>())
        .ok_or(ErrorKind::InvalidData)?;
    let length = u32::from_le_bytes(
        length.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ) as usize;
    if length > consts::FRAME_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let bytes = lz4_flex::block::decompress_size_prepended(&packed)
        .map_err(|_| ErrorKind::InvalidData)?;
    Ok(Cow::Owned(bytes))
}
