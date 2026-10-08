//! PolyASM input and native RNGD device stages.

pub mod compile;
pub mod constants;
pub mod descriptor;
pub mod device;
pub mod device_argmax;
pub mod device_compare;
pub mod device_pairwise;
pub mod device_reduce;
pub mod device_vector;
pub mod isa;
pub mod linear;
pub mod lower;
pub mod matrix_idiom;
pub mod native_argmax;
pub mod native_binary;
pub mod native_codegen;
pub mod native_compare;
pub mod native_copy;
pub mod native_core;
pub mod native_gpt_rows;
pub mod native_matmul;
pub mod native_matrix;
pub mod native_moe;
pub mod native_mxfp4;
pub mod native_pairwise;
pub mod native_probe;
pub mod native_reduce;
pub mod native_rows;
pub mod native_scalar;
pub mod native_scan;
pub mod native_scan_vector;
pub mod native_sink_attention;
pub mod native_softmax;
pub mod native_stream;
pub mod native_task;
pub mod native_vector;
pub mod source;
pub mod stage;
pub mod store;
pub mod target;
pub mod task;
pub mod telemetry;
pub mod trace;

use polytime::RuntimeImage;

/// Link and decode one PolyASM image using Polytime's own portable loader.
pub fn decode_image(bytes: &[u8]) -> Result<RuntimeImage, String> {
    let container = polytime_core::portable::container::decode(bytes)
        .map_err(|error| format!("PolyASM container: {error:?}"))?;
    polytime::Runtime::<(), (), (), ()>::default()
        .image(bytes, Some(container.header.memory_bytes))
        .map_err(|error| format!("PolyASM linked image: {error:?}"))
}
