//! Scalar-only WebAssembly policy origin for capability-bound ePipe.
//!
//! This submission guest deliberately exports one logical operation. It
//! receives authority and geometry as scalar values, formats its compiled
//! `regionsrc ! noop` policy in linear memory, and invokes the control-only
//! `run-host-raw` ePipe ABI. The embedding runtime validates the command and
//! constructs the graph, queues, and payload-bearing elements in host memory.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;
use wasm_direct_core::{
    epipe::EPipeCommand, error::bail, export, result::Result,
};

/// Originates the capability-bound consumer policy from eight scalar inputs.
///
/// The interface contains no payload pointer or payload length. `offset` and
/// `size` describe a request relative to the invocation-scoped capability;
/// only the host can resolve that request to a pre-opened object.
#[export(namespace = "epipe", name = "consume")]
pub async fn consume_epipe(
    capability: u64,
    offset: u64,
    size: u64,
    chunk_size: u64,
    ring_capacity: u64,
    pool_min_chunks: u64,
    timeout_ms: u64,
    fold_kind: u64,
) -> Result<()> {
    if size == 0
        || chunk_size == 0
        || ring_capacity == 0
        || pool_min_chunks == 0
        || timeout_ms == 0
    {
        bail!(InvalidInput, "ePipe geometry must be non-zero");
    }
    let fold = match fold_kind {
        1 => "fnv",
        2 => "crc32c",
        _ => bail!(InvalidInput, "unknown ePipe fold kind"),
    };
    let command = format!(
        "regionsrc capability={capability} offset={offset} size={size} chunk-size={chunk_size} ring-capacity={ring_capacity} pool-min-chunks={pool_min_chunks} timeout-ms={timeout_ms} fold={fold} ! noop"
    );
    EPipeCommand::new()?.eval_host(&command).await
}
