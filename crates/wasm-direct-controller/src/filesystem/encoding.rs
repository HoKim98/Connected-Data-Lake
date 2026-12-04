use alloc::vec::Vec;

use miniz_oxide::deflate::compress_to_vec_zlib;
use wasm_direct_http::HttpHandle;

const MIN_BYTES: usize = 4096;
const LEVEL: u8 = 1;

/// Compresses large listings for clients that explicitly accept RFC 9110
/// deflate.
pub(super) fn deflate(handle: &HttpHandle, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < MIN_BYTES
        || !handle
            .get_header_first("accept-encoding")
            .is_some_and(accepted)
    {
        return None;
    }
    let encoded = compress_to_vec_zlib(body, LEVEL);
    (encoded.len() < body.len()).then_some(encoded)
}

fn accepted(header: &str) -> bool {
    let mut deflate = header.split(',').filter_map(|item| {
        let (coding, parameters) = item.split_once(';').unwrap_or((item, ""));
        coding
            .trim()
            .eq_ignore_ascii_case("deflate")
            .then_some(parameters.trim())
    });
    let Some(parameters) = deflate.next() else {
        return false;
    };
    if deflate.next().is_some() {
        return false;
    }
    if parameters.is_empty() {
        return true;
    }
    let Some((name, weight)) = parameters.split_once('=') else {
        return false;
    };
    if !name.trim().eq_ignore_ascii_case("q") {
        return false;
    }
    let weight = weight.trim();
    let (whole, fraction) = weight.split_once('.').unwrap_or((weight, ""));
    fraction.len() <= 3
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
        && match whole {
            "0" => fraction.bytes().any(|byte| byte != b'0'),
            "1" => fraction.bytes().all(|byte| byte == b'0'),
            _ => false,
        }
}
