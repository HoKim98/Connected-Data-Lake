//! Every constant this crate defines.

use wasm_direct_core::epipe::EPipeEntry;

/// The bytes of one buffer chunk.
pub(crate) const BUFFER_CHUNK_SIZE: usize = 1048576; // 1MiB

/// The chunks of one buffer pool.
pub(crate) const BUFFER_QUEUE_SIZE: usize = 32;

/// Bytes one read of the controller address on standard input asks for: one,
/// so the read stops at the end of its line.
pub(crate) const CONTROLLER_CHUNK: u64 = 1;

/// The bytes and the alignment of the DMA buffer the device fills.
pub(crate) const DMA_BUFFER_SIZE: usize = 4096;

/// The bytes of the element queue ring.
pub(crate) const ELEMENT_QUEUE_BUFFER_SIZE: usize =
    ELEMENT_QUEUE_SIZE * size_of::<EPipeEntry>();

/// The entries of the element queue ring.
pub(crate) const ELEMENT_QUEUE_SIZE: usize = (8 * 3_usize).next_power_of_two();

/// The device address the read commands transfer to.
pub(crate) const NVME_READ_ADDRESS: u64 = 0x2A000;
