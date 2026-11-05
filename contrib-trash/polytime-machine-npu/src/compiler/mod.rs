//! PolyASM input and native RNGD device stages.

pub(crate) mod compile;
pub(crate) mod constants;
pub(crate) mod descriptor;
pub(crate) mod device;
pub(crate) mod device_argmax;
pub(crate) mod device_compare;
pub(crate) mod device_pairwise;
pub(crate) mod device_reduce;
pub(crate) mod device_vector;
pub(crate) mod isa;
pub(crate) mod linear;
pub(crate) mod lower;
pub(crate) mod matrix_idiom;
pub(crate) mod native_argmax;
pub(crate) mod native_binary;
pub(crate) mod native_codegen;
pub(crate) mod native_compare;
pub(crate) mod native_copy;
pub(crate) mod native_core;
pub(crate) mod native_matmul;
pub(crate) mod native_matrix;
pub(crate) mod native_mxfp4;
pub(crate) mod native_pairwise;
pub(crate) mod native_reduce;
pub(crate) mod native_rows;
pub(crate) mod native_scalar;
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) mod native_scan;
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) mod native_scan_vector;
pub(crate) mod native_softmax;
pub(crate) mod native_stream;
pub(crate) mod native_task;
pub(crate) mod native_vector;
pub(crate) mod source;
pub(crate) mod stage;
pub(crate) mod store;
pub(crate) mod target;
pub(crate) mod telemetry;
pub(crate) mod trace;

use polytime_core::ir::Image;

/// Link and decode one PolyASM image using Polytime's own portable loader.
pub(crate) fn decode_image(bytes: &[u8]) -> Result<Image, String> {
    let container = polytime_core::portable::container::decode(bytes)
        .map_err(|error| format!("PolyASM container: {error:?}"))?;
    Image::try_linked(polytime_core::ir::LinkedBytes {
        bytes: bytes.to_vec(),
        heap_end: Some(container.header.memory_bytes),
    })
    .map_err(|error| format!("PolyASM linked image: {error:?}"))
}
