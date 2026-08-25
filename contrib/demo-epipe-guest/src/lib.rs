//! Scalar-only WebAssembly policy origin for capability-bound ePipe.
//!
//! This submission guest deliberately exports one logical operation. It
//! receives authority and geometry as scalar values, decides on its own
//! whether that geometry is admissible, formats its compiled
//! `regionsrc ! noop` policy in linear memory, and invokes the control-only
//! `run-host-raw` ePipe ABI. The embedding runtime validates the command and
//! constructs the graph, queues, and payload-bearing elements in host memory.
//!
//! The admission decision is the guest's own computation, not a restatement
//! of what the host will check: the four functions below close over scalars
//! alone and stay inlinable, so their compare-and-select blocks land inside
//! the demanded work lifecycle, where the partitioner can close each into an
//! independently placeable region the planner costs on every device.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;

use wasm_direct_core::{
    epipe::EPipeCommand, error::bail, export, result::Result,
};

/// Returns the exact chunk count `size` decomposes into at `chunk_size`.
///
/// The consumer's ring retires whole chunks, so a request that does not
/// divide evenly still costs the ring one final short chunk.
fn chunk_count(size: u64, chunk_size: u64) -> u64 {
    size.div_ceil(chunk_size)
}

/// Returns the bytes the final chunk of `size` carries at `chunk_size`.
///
/// A request that divides evenly ends on a full chunk; otherwise the tail is
/// the remainder, and it is never zero.
fn tail_bytes(size: u64, chunk_size: u64) -> u64 {
    let remainder = size % chunk_size;
    if remainder == 0 {
        chunk_size
    } else {
        remainder
    }
}

/// Returns the chunks the consumer may hold before the ring blocks.
///
/// A credit needs both a ring slot and a pooled chunk, so the smaller of the
/// two bounds the flight window whichever one is scarcer.
fn flight_credits(ring_capacity: u64, pool_min_chunks: u64) -> u64 {
    if ring_capacity < pool_min_chunks {
        ring_capacity
    } else {
        pool_min_chunks
    }
}

/// Returns the nanoseconds one chunk may take inside `timeout_ms`.
///
/// The whole deadline is shared by every chunk of the request, so a geometry
/// leaving no time for a single chunk is refused here rather than timing out
/// halfway through a host-built graph.
fn chunk_budget_ns(timeout_ms: u64, chunks: u64) -> u64 {
    timeout_ms.saturating_mul(1_000_000) / chunks
}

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
    // Admission: the geometry has to retire every chunk, hold at least one
    // chunk in flight, and leave each chunk some part of the deadline.
    let chunks = chunk_count(size, chunk_size);
    let tail = tail_bytes(size, chunk_size);
    let credits = flight_credits(ring_capacity, pool_min_chunks);
    let budget_ns = chunk_budget_ns(timeout_ms, chunks);
    if chunks == 0 || tail > chunk_size || credits == 0 || budget_ns == 0 {
        bail!(InvalidInput, "ePipe geometry is not admissible");
    }
    let command = format!(
        "regionsrc capability={capability} offset={offset} size={size} chunk-size={chunk_size} ring-capacity={ring_capacity} pool-min-chunks={pool_min_chunks} timeout-ms={timeout_ms} fold={fold} ! noop"
    );
    EPipeCommand::new()?.eval_host(&command).await
}
