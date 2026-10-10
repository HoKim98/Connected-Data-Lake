//! Zero-copy ePipe transport over a shared CXL region, using ePipe's native
//! slab buffer pool — buffers travel by **index** and stay in place.
//!
//! # How it works
//!
//! Each process maps the shared region at a safe local VA; the mapping is split
//! into identical in-region offsets:
//!
//! ```plain
//! 0 ---------------------------------------------------------------- size
//! | header | descriptor ring | epoch table | ePipe slab pool (create_in) |
//! ```
//!
//! Every boundary is derived with checked arithmetic from the configured
//! region/chunk/ring/pool geometry and is stamped into the shared header. A
//! consumer checks that complete layout before attaching to the slab.
//!
//! * `cxlfilesrc` (the producer; 0 srcs, 1 sink) lays out a *real ePipe slab
//!   pool* in the pool sub-region via [`EPipeBufQueue::create_in`] and uses it
//!   as its **output** pool. Each [`call`](StaticElement::call) reads the next
//!   file chunk **directly into** an `alloc()`'d CXL chunk (the one and only
//!   ingest copy), freezes it, [`leak`](EPipeBuf::leak)s its slab index
//!   (keeping refcount 1), and pushes `(index, len)` into the SPSC ring. The
//!   boundary carries an index/length/epoch descriptor alone; the payload stays
//!   in place.
//! * `cxlsrc` (the consumer; 0 srcs, 1 sink)
//!   [`attach`](EPipeBufQueue::attach)es to the *same* slab pool and uses it as
//!   its output pool. Each `call` pops a descriptor and
//!   [`get_raw`](EPipeBufQueue::get_raw)s the chunk **in place** (zero copy —
//!   the returned [`EPipeBuf`] points straight at the shared CXL slot), then
//!   emits it downstream. Folding the FNV checksum reads the CXL slot in place;
//!   this path copies **zero** payload bytes.
//! * `regionsrc` runs that identical consumer path, but resolves a numeric
//!   runtime-granted capability instead of accepting a host pathname.
//!
//! # Refcount handoff protocol (single-producer / single-consumer)
//!
//! The producer is the *sole allocator*; the consumer only `get_raw` + drops.
//!
//! 1. producer `alloc()` → chunk refcount becomes 1;
//! 2. producer `leak(index)` → refcount stays 1 (the reference stays live),
//!    index published;
//! 3. consumer `get_raw(index)` observes the canonical reference, temporarily
//!    clones it (refcount 2), re-reads the epoch and allocation sequence, then
//!    drops the raw guard to adopt exactly one reference (back to 1);
//! 4. the runtime clones the adopted buf for the downstream sink as it needs;
//!    the source-side copy then drops while the count stays above zero;
//! 5. the downstream element (`noop`) drops the final copy → refcount 0 → chunk
//!    freed;
//! 6. a later producer `alloc()` reclaims that free chunk.
//!
//! The SPSC ring gives flow control: the producer waits ([`yield_now`]) when
//! the ring is full *or* every chunk is in use; the consumer waits when the
//! ring is empty. Both refcount and ring state live in the shared CXL region,
//! so the two processes coordinate through that region alone.
//!
//! # Lifetime
//!
//! Per the eDMA rule "a child work ends within its parent's life", the
//! [`EdmaMmap`] parks the mapping in an idle child work; the element owns the
//! `EdmaMmap`, so the region is `munmap`ped when the pipeline (the parent work)
//! ends. The mapping is created in `link_sinks` (where the pool must already
//! exist) and handed to the element through a thread-local staging queue in
//! `init`.

extern crate alloc;

use alloc::{collections::VecDeque, string::String};
use core::{
    cell::RefCell,
    mem::{self, MaybeUninit, align_of, size_of},
    sync::atomic::{AtomicU64, Ordering},
};
use std::{
    collections::BTreeMap,
    os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd},
    time::{Duration, Instant},
};

use serde::Deserialize;
use wasm_direct_core::{
    alloc::{RawSlabAlloc, get_capacity_for_slab_alloc},
    buf::{Buf, BufDyn},
    epipe::{
        EPipeBuf, EPipeBufQueue, ElementContext, ElementResult, StaticElement,
        static_element,
    },
    error::bail,
    fs,
    future::{requeue, yield_now},
    mmap::Mmap,
    page::PAGE_SIZE,
    path::PathBuf,
    primitive::{BigPrimitive, ShortPrimitive, U64Primitive},
    result::Result,
};

use crate::{
    consts::{
        CRC32C_POLY, CRC32C_SEED, CXL_ALIGN, DEFAULT_POOL_MIN_CHUNKS,
        DEFAULT_RING_CAPACITY, DEFAULT_TIMEOUT_MS, FNV_OFFSET, FNV_PRIME,
        LAYOUT_VERSION, MAGIC, TERMINAL_ABORTED, TERMINAL_RUNNING,
        TERMINAL_SUCCESS,
    },
    edma_mmap::EdmaMmap,
    rejection::{EPipeRejection, EPipeRejectionReason, EPipeRejectionStage},
};

// ---------------------------------------------------------------------------
// CXL region layout
// ---------------------------------------------------------------------------

/// One cache-line-isolated atomic cursor.
#[repr(C, align(64))]
struct Slot {
    v: AtomicU64,
    _pad: [u8; 64 - 8],
}

/// A single buffer-handoff descriptor: the slab chunk `index`, its `len`, and
/// the producer-stamped publish `epoch` that gives the named slot a position-
/// independent IDENTITY. The bare `(index,len)` form names only a *slot*, so a
/// stale/replayed descriptor whose slot the producer reclaims and reallocs
/// reads the new bytes silently (`get_raw` checks refcount only). The `epoch`,
/// paired with the in-region per-chunk [`epoch_table`], lets the consumer
/// detect that silent cross-address-space ABA in place (0 boundary copies).
#[repr(C, align(32))]
struct Desc {
    index: AtomicU64,
    len: AtomicU64,
    epoch: AtomicU64,
}

/// Handoff control block at the start of the shared region. All geometry is
/// producer-stamped before `magic` is published and checked by the consumer.
#[repr(C)]
struct Header {
    magic: Slot, // set (Release) once the pool + ring are formatted
    layout_version: Slot,
    request_nonce: Slot, // fresh consumer challenge for this invocation
    run_nonce: Slot,     // producer acknowledgement of request_nonce
    prepare_seq: Slot,   // odd only while allocation gains a fresh slot epoch
    prod: Slot,          // producer cursor: total descriptors pushed
    cons: Slot,          // consumer cursor: total descriptors popped
    terminal: Slot,      // Running, Success, or Aborted
    csum: Slot,          // producer's final fold over the whole stream
    final_bytes: Slot,
    fold_kind: Slot,
    chunk_size: Slot,
    region_size: Slot,
    ring_offset: Slot,
    ring_capacity: Slot,
    epoch_offset: Slot,
    epoch_slots: Slot,
    pool_offset: Slot,
    pool_len: Slot,
    pool_chunks: Slot,
    pool_min_chunks: Slot,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegionLayout {
    region_size: usize,
    chunk_size: usize,
    ring_offset: usize,
    ring_capacity: usize,
    epoch_offset: usize,
    epoch_slots: usize,
    pool_offset: usize,
    pool_len: usize,
    pool_chunks: usize,
    pool_min_chunks: usize,
}

#[inline]
fn checked_align_up(value: usize, align: usize, what: &str) -> Result<usize> {
    match value.checked_add(align - 1).map(|v| v & !(align - 1)) {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "{what} overflows address arithmetic"),
    }
}

/// Returns the shortest pool extent for exactly `chunks` power-of-two slots at
/// the mapped address. This mirrors `EPipeBufQueue::create_in`'s header, data
/// alignment, metadata, and payload arithmetic, so `create_in` chooses exactly
/// `chunks` slots there, and leaves the backing pages past that extent idle.
fn pool_len_for_exact_chunks(
    base_addr: usize,
    pool_offset: usize,
    chunk_size: usize,
    chunks: usize,
) -> Result<usize> {
    if !chunks.is_power_of_two() {
        bail!(
            InvalidInput,
            "active pool chunk count must be a power of two"
        )
    }
    let region_addr = match base_addr.checked_add(pool_offset) {
        Some(v) => v,
        None => bail!(InvalidInput, "pool address overflows"),
    };
    let header_addr = checked_align_up(
        region_addr,
        align_of::<RawSlabAlloc>(),
        "pool header alignment",
    )?;
    let pool_header_end = match (header_addr - region_addr)
        .checked_add(size_of::<RawSlabAlloc>())
    {
        Some(v) => v,
        None => bail!(InvalidInput, "pool header end overflows"),
    };
    let block = match get_capacity_for_slab_alloc(chunk_size, 1) {
        Some(v) => v,
        None => bail!(InvalidInput, "chunk-size is too large"),
    };
    let data_align = Ord::max(block - chunk_size, chunk_size);
    let data_addr = match region_addr.checked_add(pool_header_end) {
        Some(v) => v,
        None => bail!(InvalidInput, "pool data address overflows"),
    };
    let data_aligned =
        checked_align_up(data_addr, data_align, "pool data alignment")?;
    let blocks = match block.checked_mul(chunks) {
        Some(v) => v,
        None => bail!(InvalidInput, "active pool extent overflows"),
    };
    match (data_aligned - region_addr).checked_add(blocks) {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "active pool length overflows"),
    }
}

/// Derives the complete in-region layout from the run-time geometry alone.
/// The active slab is credit-bounded: backing capacity beyond the run-time
/// ring/pool demand stays mapped and outside the allocator's rotating working
/// set.
fn derive_layout(
    base_addr: usize,
    region_size: usize,
    chunk_size: usize,
    ring_capacity: usize,
    pool_min_chunks: usize,
) -> Result<RegionLayout> {
    if region_size == 0
        || chunk_size == 0
        || ring_capacity == 0
        || pool_min_chunks == 0
    {
        bail!(
            InvalidInput,
            "region, chunk, ring-capacity, and pool-min-chunks must be non-zero"
        )
    }
    if !chunk_size.is_power_of_two() {
        bail!(InvalidInput, "chunk-size must be a power of two")
    }

    let ring_offset = checked_align_up(
        size_of::<Header>(),
        align_of::<Desc>(),
        "ring offset",
    )?;
    let ring_bytes = match size_of::<Desc>().checked_mul(ring_capacity) {
        Some(v) => v,
        None => bail!(InvalidInput, "descriptor ring size overflows"),
    };
    let ring_end = match ring_offset.checked_add(ring_bytes) {
        Some(v) if v < region_size => v,
        _ => bail!(
            InvalidInput,
            "region is too small for the configured descriptor ring"
        ),
    };
    let epoch_offset = checked_align_up(
        ring_end,
        align_of::<AtomicU64>(),
        "epoch-table offset",
    )?;
    let active_floor = Ord::max(pool_min_chunks, ring_capacity);
    let pool_chunks = match active_floor.checked_next_power_of_two() {
        Some(v) => v,
        None => bail!(InvalidInput, "active pool chunk count is too large"),
    };
    let epoch_slots = pool_chunks;
    let epoch_bytes = match size_of::<AtomicU64>().checked_mul(epoch_slots) {
        Some(v) => v,
        None => bail!(InvalidInput, "epoch table size overflows"),
    };
    let epoch_end = match epoch_offset.checked_add(epoch_bytes) {
        Some(v) => v,
        None => bail!(InvalidInput, "epoch table end overflows"),
    };
    let pool_offset =
        checked_align_up(epoch_end, align_of::<RawSlabAlloc>(), "pool offset")?;
    let pool_len = pool_len_for_exact_chunks(
        base_addr,
        pool_offset,
        chunk_size,
        pool_chunks,
    )?;
    if !matches!(pool_offset.checked_add(pool_len), Some(v) if v <= region_size)
    {
        bail!(
            InvalidInput,
            "region is too small for active pool chunks={pool_chunks}"
        )
    }
    Ok(RegionLayout {
        region_size,
        chunk_size,
        ring_offset,
        ring_capacity,
        epoch_offset,
        epoch_slots,
        pool_offset,
        pool_len,
        pool_chunks,
        pool_min_chunks,
    })
}

#[inline]
unsafe fn header<'a>(base: *mut u8) -> &'a Header {
    unsafe { &*base.cast::<Header>() }
}

/// The descriptor ring, laid out right after the [`Header`].
#[inline]
unsafe fn ring<'a>(base: *mut u8, layout: &RegionLayout) -> &'a [Desc] {
    unsafe {
        let ptr = base.add(layout.ring_offset).cast::<Desc>();
        ::core::slice::from_raw_parts(ptr, layout.ring_capacity)
    }
}

/// The per-chunk epoch side table, laid out right after the ring, IN the shared
/// region (same untrusted medium as the payload). `epoch_table(base)[index]`
/// holds the publish epoch the producer last stamped for slab chunk `index`;
/// the consumer compares it against the descriptor's `epoch` to detect a
/// reclaimed/recycled slot. Read in place; the table stays on its side of the
/// boundary.
#[inline]
unsafe fn epoch_table<'a>(
    base: *mut u8,
    layout: &RegionLayout,
) -> &'a [AtomicU64] {
    unsafe {
        let ptr = base.add(layout.epoch_offset).cast::<AtomicU64>();
        ::core::slice::from_raw_parts(ptr, layout.epoch_slots)
    }
}

/// FNV-1a (64-bit) over `bytes`, folded into `h`. Scalar byte loads, free of
/// libc and AVX, so it is safe over CXL device memory and matches end-to-end
/// across processes. This is the *only* read of the payload on either side, and
/// it reads the payload in place.
#[inline]
fn fnv1a(h: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(h, |h, &b| (h ^ u64::from(b)).wrapping_mul(FNV_PRIME))
}

/// CRC32C (Castagnoli) folded into the low 32 bits of the accumulator, read in
/// place over `bytes`. On x86-64 with SSE4.2 it uses the hardware CRC32
/// instruction; a portable byte-wise fallback with the same reflected
/// polynomial keeps the value bit-for-bit identical on any host, so producer
/// and consumer always agree. Like [`fnv1a`], this is the only read of the
/// payload and copies zero bytes across the boundary.
#[inline]
fn crc32c(h: u64, bytes: &[u8]) -> u64 {
    cfg_select! {
        target_arch = "x86_64" => {
            if ::std::is_x86_feature_detected!("sse4.2") {
                // SAFETY: guarded by the runtime SSE4.2 feature check above.
                unsafe { crc32c_hw(h, bytes) }
            } else {
                crc32c_sw(h, bytes)
            }
        }
        _ => crc32c_sw(h, bytes),
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_hw(h: u64, bytes: &[u8]) -> u64 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};
    let mut c = u64::from(low32(h));
    let (words, remainder) = bytes.as_chunks::<{ size_of::<u64>() }>();
    for word in words {
        c = _mm_crc32_u64(c, u64::from_le_bytes(*word));
    }
    let mut c32 = low32(c);
    for &b in remainder {
        c32 = _mm_crc32_u8(c32, b);
    }
    u64::from(c32)
}

/// The low thirty-two bits, which is the whole of a CRC32 accumulator.
///
/// The wider word is what the intrinsic and the accumulator are spelled in;
/// the value always fits the low half, so taking it keeps the whole value.
#[inline]
const fn low32(value: u64) -> u32 {
    let [byte0, byte1, byte2, byte3, ..] = value.to_le_bytes();
    u32::from_le_bytes([byte0, byte1, byte2, byte3])
}

/// Portable reflected-CRC32C fallback (Castagnoli polynomial 0x82F63B78),
/// bit-for-bit identical to [`crc32c_hw`] so the two are interchangeable.
fn crc32c_sw(h: u64, bytes: &[u8]) -> u64 {
    let mut crc = low32(h);
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
        }
    }
    u64::from(crc)
}

/// Integrity-fold algorithm, chosen per run (producer and consumer must agree,
/// exactly like the slab geometry). Both fold a single pass over the payload
/// read in place and copy zero bytes across the boundary. `Fnv` is a byte-wise
/// software fold; `Crc32c` uses the hardware CRC32 instruction where available.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FoldKind {
    Fnv,
    Crc32c,
}

impl FoldKind {
    /// Parses a fold name: `fnv` (or `fnv1a`) and `crc32c` (or `crc`).
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fnv" | "fnv1a" => Ok(FoldKind::Fnv),
            "crc32c" | "crc" => Ok(FoldKind::Crc32c),
            other => {
                bail!(
                    InvalidInput,
                    "unknown fold {other:?} (want fnv or crc32c)"
                )
            }
        }
    }

    /// The accumulator seed for this fold.
    #[inline]
    fn seed(self) -> u64 {
        match self {
            FoldKind::Fnv => FNV_OFFSET,
            FoldKind::Crc32c => CRC32C_SEED,
        }
    }

    /// Fold `bytes` (read in place) into accumulator `h`.
    #[inline]
    fn fold(self, h: u64, bytes: &[u8]) -> u64 {
        match self {
            FoldKind::Fnv => fnv1a(h, bytes),
            FoldKind::Crc32c => crc32c(h, bytes),
        }
    }

    /// The number the shared header and the guest ABI carry for this fold.
    #[inline]
    pub const fn wire(self) -> u64 {
        match self {
            FoldKind::Fnv => 1,
            FoldKind::Crc32c => 2,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            FoldKind::Fnv => "fnv",
            FoldKind::Crc32c => "crc32c",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EPipeTerminalRole {
    Producer,
    Consumer,
}

impl EPipeTerminalRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Consumer => "consumer",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EPipeSuccessTerminal {
    pub role: EPipeTerminalRole,
    pub run_tag: u64,
    pub observed_bytes: u64,
    pub fold: FoldKind,
    pub fold_value: u64,
}

#[derive(Default)]
struct SuccessTerminalRecorder {
    count: usize,
    first: Option<EPipeSuccessTerminal>,
}

thread_local! {
    static SUCCESS_TERMINAL: RefCell<SuccessTerminalRecorder> =
        RefCell::new(SuccessTerminalRecorder::default());

    static REJECTION: RefCell<Option<EPipeRejection>> =
        const { RefCell::new(None) };

    static REGION_CAPABILITIES: RefCell<BTreeMap<u64, RegionCapability>> =
        const { RefCell::new(BTreeMap::new()) };

    static CXL_STAGE: RefCell<VecDeque<StagedRegion>> =
        const { RefCell::new(VecDeque::new()) };
}

/// Forgets the rejection a previous run recorded.
pub fn clear_epipe_rejection() {
    REJECTION.with(|slot| *slot.borrow_mut() = None);
}

/// Answers the rejection this run recorded, and forgets it.
#[must_use]
pub fn take_epipe_rejection() -> Option<EPipeRejection> {
    REJECTION.with(|slot| slot.borrow_mut().take())
}

/// Records one rejection, keeping the first where a run answers several.
fn record_epipe_rejection(rejection: EPipeRejection) {
    REJECTION.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(rejection);
        }
    });
}

pub fn clear_epipe_success_terminal() {
    SUCCESS_TERMINAL.with(|slot| {
        *slot.borrow_mut() = SuccessTerminalRecorder::default();
    });
}

fn record_epipe_success_terminal(terminal: EPipeSuccessTerminal) -> Result<()> {
    SUCCESS_TERMINAL.with(|slot| {
        let mut recorder = slot.borrow_mut();
        recorder.count = match recorder.count.checked_add(1) {
            Some(count) => count,
            None => bail!(InvalidData, "ePipe success terminal count overflow"),
        };
        if recorder.first.is_none() {
            recorder.first = Some(terminal);
        }
        if recorder.count != 1 {
            bail!(
                InvalidData,
                "multiple ePipe success terminals in one runner invocation"
            )
        }
        Ok(())
    })
}

pub fn take_epipe_success_terminal(
    expected_role: EPipeTerminalRole,
    required: bool,
) -> Result<Option<EPipeSuccessTerminal>> {
    SUCCESS_TERMINAL.with(|slot| {
        let recorder = mem::take(&mut *slot.borrow_mut());
        match (recorder.count, recorder.first) {
            (0, None) if !required => Ok(None),
            (0, None) => bail!(
                InvalidData,
                "successful ePipe invocation lacks a terminal record"
            ),
            (1, Some(terminal)) if terminal.role == expected_role => {
                Ok(Some(terminal))
            }
            (1, Some(terminal)) => bail!(
                InvalidData,
                "ePipe terminal role mismatch: got {}, expected {}",
                terminal.role.as_str(),
                expected_role.as_str()
            ),
            _ => bail!(
                InvalidData,
                "successful ePipe invocation has {} terminal records",
                recorder.count
            ),
        }
    })
}

fn default_fold() -> String {
    "fnv".into()
}

// ePipe arg numbers arrive as JSON strings (the grammar keeps numbers as
// arbitrary-precision text), so numeric template fields are `String` + parsed.
fn default_size() -> String {
    (64 * 1024 * 1024_u64).to_string()
}

fn default_offset() -> String {
    "0".into()
}

fn default_chunk() -> String {
    PAGE_SIZE.to_string()
}

fn default_ring_capacity() -> String {
    DEFAULT_RING_CAPACITY.to_string()
}

fn default_pool_min_chunks() -> String {
    DEFAULT_POOL_MIN_CHUNKS.to_string()
}

fn default_timeout_ms() -> String {
    DEFAULT_TIMEOUT_MS.to_string()
}

fn parse_u64(s: &str, what: &str) -> Result<u64> {
    match s.trim().parse::<u64>() {
        Ok(v) => Ok(v),
        Err(_) => bail!(InvalidInput, "invalid {what}: {s:?}"),
    }
}

fn parse_nonzero_usize(s: &str, what: &str) -> Result<usize> {
    let value = parse_u64(s, what)?;
    if value == 0 {
        bail!(InvalidInput, "{what} must be non-zero")
    }
    match usize::try_from(value) {
        Ok(v) => Ok(v),
        Err(_) => bail!(InvalidInput, "{what} exceeds this platform's width"),
    }
}

/// The mapping extent of a region of `bytes`: the mmap backend allocates
/// power-of-two windows of at least one page, and the region takes its whole
/// window, sized with checked arithmetic.
pub fn region_extent(bytes: usize) -> Result<usize> {
    match bytes.checked_next_power_of_two() {
        Some(v) => Ok(Ord::max(v, PAGE_SIZE)),
        None => bail!(InvalidInput, "size is too large to map"),
    }
}

fn normalize_region_size(s: &str) -> Result<usize> {
    region_extent(parse_nonzero_usize(s, "size")?)
}

fn normalize_chunk(s: &str) -> Result<usize> {
    let chunk = parse_nonzero_usize(s, "chunk-size")?;
    match chunk.checked_next_power_of_two() {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "chunk-size is too large"),
    }
}

#[derive(Copy, Clone, Debug)]
struct TransportConfig {
    region_size: usize,
    chunk_size: usize,
    ring_capacity: usize,
    pool_min_chunks: usize,
    timeout: Duration,
}

fn parse_transport_config(
    size: &str,
    chunk_size: &str,
    ring_capacity: &str,
    pool_min_chunks: &str,
    timeout_ms: &str,
) -> Result<TransportConfig> {
    let timeout_ms = parse_u64(timeout_ms, "timeout-ms")?;
    if timeout_ms == 0 {
        bail!(InvalidInput, "timeout-ms must be non-zero")
    }
    let timeout = Duration::from_millis(timeout_ms);
    deadline_after(timeout)?;
    Ok(TransportConfig {
        region_size: normalize_region_size(size)?,
        chunk_size: normalize_chunk(chunk_size)?,
        ring_capacity: parse_nonzero_usize(ring_capacity, "ring-capacity")?,
        pool_min_chunks: parse_nonzero_usize(
            pool_min_chunks,
            "pool-min-chunks",
        )?,
        timeout,
    })
}

#[inline]
fn deadline_after(timeout: Duration) -> Result<Instant> {
    match Instant::now().checked_add(timeout) {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "timeout-ms is too large"),
    }
}

fn map_cxl_path(
    path: &str,
    offset: u64,
    size: usize,
    slab_alignment: usize,
) -> Result<EdmaMmap> {
    EdmaMmap::from_cxl_aligned(
        path,
        offset,
        size,
        Ord::max(CXL_ALIGN, slab_alignment),
    )
}

/// A runtime-granted region capability. Registration duplicates the fd, so
/// the registry owns its lifetime independently of the caller.
struct RegionCapability {
    fd: OwnedFd,
    base_offset: u64,
    extent: u64,
    run_nonce: u64,
    max_wait: Duration,
}

/// Register a numeric capability granted by the embedding runtime.
///
/// `base_offset..base_offset+extent` is the one part of `fd` visible through
/// `regionsrc`; guest pipeline text names the numeric capability alone, with
/// zero host pathnames.
/// `max_wait_ms` is host policy and bounds every synchronous or asynchronous
/// wait requested by the guest graph that consumes this one-shot grant.
pub fn register_region_capability(
    id: u64,
    fd: RawFd,
    base_offset: u64,
    extent: u64,
    max_wait_ms: u64,
) -> Result<()> {
    if fd < 0 || extent == 0 || max_wait_ms == 0 {
        bail!(
            InvalidInput,
            "region capability requires a valid fd, non-zero extent, and non-zero max-wait"
        )
    }
    if base_offset.checked_add(extent).is_none() {
        bail!(
            InvalidInput,
            "region capability base-offset + extent overflows"
        )
    }
    let max_wait = Duration::from_millis(max_wait_ms);
    if Instant::now().checked_add(max_wait).is_none() {
        bail!(InvalidInput, "region capability max-wait-ms is too large")
    }
    let run_nonce = fresh_run_nonce_excluding(0)?;
    let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
    REGION_CAPABILITIES.with(|caps| {
        let mut caps = caps.borrow_mut();
        if caps.contains_key(&id) {
            bail!(
                AlreadyExists,
                "region capability {id} is already registered"
            )
        }
        caps.insert(
            id,
            RegionCapability {
                fd: owned,
                base_offset,
                extent,
                run_nonce,
                max_wait,
            },
        );
        Ok(())
    })
}

/// Obtains an unpredictable, non-zero invocation identity. The nonce is a
/// freshness token rather than a secret: it prevents a newly granted consumer
/// from accepting a terminal record left in persistent backing by an earlier
/// invocation.
fn fresh_run_nonce_excluding(excluded: u64) -> Result<u64> {
    use std::io::Read;

    let mut random = ::std::fs::File::open("/dev/urandom")?;
    loop {
        let mut bytes = [0u8; size_of::<u64>()];
        random.read_exact(&mut bytes)?;
        let nonce = u64::from_ne_bytes(bytes);
        if nonce != 0 && nonce != excluded {
            return Ok(nonce);
        }
    }
}

/// Drops every runtime-granted capability on the current runner thread.
pub fn clear_region_capabilities() {
    REGION_CAPABILITIES.with(|caps| caps.borrow_mut().clear());
    // Also release mappings staged by an instantiation that failed before
    // `init`.
    CXL_STAGE.with(|stage| stage.borrow_mut().clear());
}

/// The absolute file offset of `size` bytes at `relative_offset` inside the
/// grant `base_offset..base_offset+extent`.
fn checked_capability_window(
    base_offset: u64,
    extent: u64,
    relative_offset: u64,
    size: usize,
) -> Result<i64> {
    if size == 0 {
        bail!(
            InvalidInput,
            "region capability request size must be non-zero"
        )
    }
    let size = size.to_u64();
    let relative_end = match relative_offset.checked_add(size) {
        Some(v) => v,
        None => {
            bail!(
                InvalidInput,
                "region capability relative offset + size overflows"
            )
        }
    };
    if relative_end > extent {
        bail!(
            InvalidInput,
            "region capability request exceeds its granted extent"
        )
    }
    let absolute = match base_offset.checked_add(relative_offset) {
        Some(v) => v,
        None => {
            bail!(InvalidInput, "region capability absolute offset overflows")
        }
    };
    let absolute_end = match absolute.checked_add(size) {
        Some(v) => v,
        None => bail!(InvalidInput, "region capability mmap end overflows"),
    };
    match (i64::try_from(absolute), i64::try_from(absolute_end)) {
        (Ok(absolute), Ok(_)) => Ok(absolute),
        _ => bail!(
            InvalidInput,
            "region capability mmap offset is out of range"
        ),
    }
}

/// Consumes a region grant exactly once. Removing the entry ahead of every
/// further check makes both successful and failed mapping attempts fail
/// closed: a graph instantiates at most one consumer over each SPSC
/// capability.
fn take_region_capability(id: u64) -> Result<RegionCapability> {
    REGION_CAPABILITIES.with(|caps| match caps.borrow_mut().remove(&id) {
        Some(cap) => Ok(cap),
        None => {
            record_epipe_rejection(EPipeRejection::new(
                EPipeRejectionReason::CapabilityNotFound,
                EPipeRejectionStage::CapabilityLookup,
            ));
            bail!(
                NotFound,
                "region capability {id} is absent: ungranted or consumed"
            )
        }
    })
}

fn map_registered_capability(
    id: u64,
    relative_offset: u64,
    size: usize,
    slab_alignment: usize,
    requested_wait: Duration,
) -> Result<(EdmaMmap, u64)> {
    // Take first: every later error consumes the authority as well.
    let cap = take_region_capability(id)?;
    enforce_wait_budget(requested_wait, cap.max_wait)?;
    let file_offset = checked_capability_window(
        cap.base_offset,
        cap.extent,
        relative_offset,
        size,
    )?;
    let overlay = Mmap::with_capacity(size)
        .fd(cap.fd.as_raw_fd())
        .offset(file_offset)
        .shared();
    let map = EdmaMmap::from_overlay(
        overlay,
        size,
        Ord::max(CXL_ALIGN, slab_alignment),
    )?;
    Ok((map, cap.run_nonce))
}

fn enforce_wait_budget(requested: Duration, granted: Duration) -> Result<()> {
    if requested.is_zero() || requested > granted {
        bail!(
            PermissionDenied,
            "requested wait {:?} exceeds capability grant {:?}",
            requested,
            granted
        )
    }
    Ok(())
}

fn pool_region(
    base: *mut u8,
    layout: &RegionLayout,
) -> (*mut MaybeUninit<u8>, usize) {
    // SAFETY: `derive_layout` bounds pool_offset + pool_len by region_size.
    let pool =
        unsafe { base.add(layout.pool_offset).cast::<MaybeUninit<u8>>() };
    (pool, layout.pool_len)
}

/// The geometry fields of `h` beside the values `layout` and `fold` give
/// them; the producer stamps them and the consumer matches them.
fn geometry_fields<'a>(
    h: &'a Header,
    layout: &RegionLayout,
    fold: FoldKind,
) -> [(&'static str, &'a Slot, u64); 12] {
    [
        ("layout-version", &h.layout_version, LAYOUT_VERSION),
        ("fold", &h.fold_kind, fold.wire()),
        ("chunk-size", &h.chunk_size, layout.chunk_size.to_u64()),
        ("region-size", &h.region_size, layout.region_size.to_u64()),
        ("ring-offset", &h.ring_offset, layout.ring_offset.to_u64()),
        (
            "ring-capacity",
            &h.ring_capacity,
            layout.ring_capacity.to_u64(),
        ),
        (
            "epoch-offset",
            &h.epoch_offset,
            layout.epoch_offset.to_u64(),
        ),
        ("epoch-slots", &h.epoch_slots, layout.epoch_slots.to_u64()),
        ("pool-offset", &h.pool_offset, layout.pool_offset.to_u64()),
        ("pool-len", &h.pool_len, layout.pool_len.to_u64()),
        ("pool-chunks", &h.pool_chunks, layout.pool_chunks.to_u64()),
        (
            "pool-min-chunks",
            &h.pool_min_chunks,
            layout.pool_min_chunks.to_u64(),
        ),
    ]
}

fn stamp_header(h: &Header, layout: &RegionLayout, fold: FoldKind) {
    h.magic.v.store(0, Ordering::Release);
    for slot in [
        &h.request_nonce,
        &h.run_nonce,
        &h.prepare_seq,
        &h.prod,
        &h.cons,
        &h.csum,
        &h.final_bytes,
    ] {
        slot.v.store(0, Ordering::Relaxed);
    }
    h.terminal.v.store(TERMINAL_RUNNING, Ordering::Relaxed);
    for (_, slot, value) in geometry_fields(h, layout, fold) {
        slot.v.store(value, Ordering::Relaxed);
    }
    h.magic.v.store(MAGIC, Ordering::Release);
}

/// Publishes (or re-publishes after a concurrent producer format) the
/// consumer's fresh challenge and reports whether the producer has
/// acknowledged exactly this invocation. Repeating the store keeps a
/// consumer-first challenge alive across a producer-side header reset.
fn offer_run_nonce(h: &Header, nonce: u64) -> bool {
    // Write through a header of the current layout alone. A delayed current
    // producer publishes this MAGIC and then waits for the offer.
    if h.magic.v.load(Ordering::Acquire) != MAGIC {
        return false;
    }
    h.request_nonce.v.store(nonce, Ordering::Release);
    h.magic.v.load(Ordering::Acquire) == MAGIC
        && h.run_nonce.v.load(Ordering::Acquire) == nonce
}

/// Selects the invocation identity from the compatible header snapshot taken
/// before the first offer, so a retained completed run stays distinct from a
/// newly granted consumer even when the random candidate collides with it.
/// The caller calls this function once, ahead of the offer loop, so an
/// acknowledgement of the current offer keeps the sampled identity.
fn run_nonce_before_first_offer(h: &Header, candidate: u64) -> Result<u64> {
    if h.magic.v.load(Ordering::Acquire) != MAGIC
        || h.layout_version.v.load(Ordering::Acquire) != LAYOUT_VERSION
    {
        return Ok(candidate);
    }
    let retained = h.run_nonce.v.load(Ordering::Acquire);
    if retained == candidate {
        fresh_run_nonce_excluding(retained)
    } else {
        Ok(candidate)
    }
}

/// Acknowledges the first non-zero challenge for the freshly formatted run.
/// Once `run_nonce` is non-zero, the active single-consumer stream keeps its
/// target against later requests.
fn acknowledge_run_nonce(h: &Header) -> Option<u64> {
    if h.run_nonce.v.load(Ordering::Acquire) != 0 {
        return None;
    }
    let nonce = h.request_nonce.v.load(Ordering::Acquire);
    if nonce == 0 {
        return None;
    }
    h.run_nonce.v.store(nonce, Ordering::Release);
    Some(nonce)
}

fn check_run_nonce(h: &Header, expected: u64) -> Result<()> {
    let magic = h.magic.v.load(Ordering::Acquire);
    let observed = h.run_nonce.v.load(Ordering::Acquire);
    if expected == 0 || magic != MAGIC || observed != expected {
        bail!(
            InvalidData,
            "shared run generation changed: expected {expected:#018x}, observed {observed:#018x}"
        )
    }
    Ok(())
}

/// Opens the allocation-to-epoch-stamp interval, which runs free of awaits and
/// payload access up to [`finish_epoch_prepare`]; the odd value lets a
/// consumer detect a slot whose refcount turns live ahead of its fresh
/// epoch.
fn begin_epoch_prepare(h: &Header) -> Result<u64> {
    let previous = h.prepare_seq.v.fetch_add(1, Ordering::AcqRel);
    if previous & 1 != 0 {
        // Restore an even value before failing closed. There is exactly one
        // conforming producer, so an odd predecessor means corrupted state.
        h.prepare_seq
            .v
            .store(previous.wrapping_add(1), Ordering::Release);
        bail!(
            InvalidData,
            "shared allocation prepare sequence is already odd"
        )
    }
    Ok(previous.wrapping_add(1))
}

fn finish_epoch_prepare(h: &Header, odd: u64) {
    h.prepare_seq
        .v
        .store(odd.wrapping_add(1), Ordering::Release);
}

/// Publishes the producer's terminal `state` with its final fold and length.
fn publish_terminal(h: &Header, state: u64, csum: u64, final_bytes: u64) {
    h.csum.v.store(csum, Ordering::Relaxed);
    h.final_bytes.v.store(final_bytes, Ordering::Relaxed);
    h.terminal.v.store(state, Ordering::Release);
}

/// Answers `true` for a successful terminal record that passes every check.
fn check_terminal(
    h: &Header,
    run_nonce: u64,
    observed_csum: u64,
    observed_bytes: u64,
) -> Result<bool> {
    check_run_nonce(h, run_nonce)?;
    match h.terminal.v.load(Ordering::Acquire) {
        TERMINAL_RUNNING => Ok(false),
        TERMINAL_SUCCESS => {
            let expected_bytes = h.final_bytes.v.load(Ordering::Relaxed);
            if observed_bytes != expected_bytes {
                bail!(
                    InvalidData,
                    "shared stream length mismatch: got {observed_bytes}, expected {expected_bytes}"
                )
            }
            let expected_csum = h.csum.v.load(Ordering::Relaxed);
            if observed_csum != expected_csum {
                bail!(
                    InvalidData,
                    "shared stream checksum mismatch: got {observed_csum:#018x}, expected {expected_csum:#018x}"
                )
            }
            // A terminal record raced by a region reformat fails this check.
            check_run_nonce(h, run_nonce)?;
            Ok(true)
        }
        TERMINAL_ABORTED => {
            let final_bytes = h.final_bytes.v.load(Ordering::Relaxed);
            bail!(
                ConnectionAborted,
                "shared producer aborted after {final_bytes} bytes"
            )
        }
        value => bail!(InvalidData, "invalid shared terminal state {value}"),
    }
}

fn check_header(
    h: &Header,
    layout: &RegionLayout,
    fold: FoldKind,
) -> Result<()> {
    for (name, slot, expected) in geometry_fields(h, layout, fold) {
        let observed = slot.v.load(Ordering::Acquire);
        if observed != expected {
            bail!(
                InvalidData,
                "shared layout mismatch for {name}: producer {observed}, consumer {expected}"
            )
        }
    }
    Ok(())
}

struct StagedRegion {
    map: EdmaMmap,
    layout: RegionLayout,
    timeout: Duration,
    run_nonce: u64,
}

fn stage_put(
    map: EdmaMmap,
    layout: RegionLayout,
    timeout: Duration,
    run_nonce: u64,
) {
    CXL_STAGE.with(|stage| {
        stage.borrow_mut().push_back(StagedRegion {
            map,
            layout,
            timeout,
            run_nonce,
        });
    });
}

fn stage_take() -> Result<StagedRegion> {
    match CXL_STAGE.with(|stage| stage.borrow_mut().pop_front()) {
        Some(staged) => Ok(staged),
        None => bail!(Other, "link_sinks left the shared mapping unstaged"),
    }
}

// ---------------------------------------------------------------------------
// cxlfilesrc — produce: stream a file into the shared CXL slab pool, by index
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CxlfilesrcTemplate {
    /// File to stream into the shared CXL pool.
    pub path: PathBuf,
    /// Shared CXL device (e.g. /dev/dax0.0) — or a backing file for a local
    /// check.
    pub cxl: String,
    #[serde(default = "default_offset")]
    pub offset: String,
    #[serde(default = "default_size")]
    pub size: String,
    #[serde(default = "default_chunk", alias = "bs")]
    pub chunk_size: String,
    #[serde(default = "default_ring_capacity")]
    pub ring_capacity: String,
    #[serde(default = "default_pool_min_chunks")]
    pub pool_min_chunks: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: String,
    /// Integrity fold (`fnv` or `crc32c`); must match the consumer.
    #[serde(default = "default_fold")]
    pub fold: String,
}

#[static_element]
pub struct Cxlfilesrc {
    base: *mut u8,
    file: Option<fs::File>,
    chunk_size: usize,
    offset: i64,
    size: u64,
    prod: u64,
    csum: u64,
    fold: FoldKind, // integrity fold selected per run; matches the consumer
    epoch: u64,     // monotonic publish counter, stamped per descriptor
    completed: bool,
    layout: RegionLayout,
    timeout: Duration,
    /// The eDMA mapping that owns the region's lifetime as idle child work.
    ///
    /// Declaration order puts the field last, so the region drops once
    /// `Drop for Cxlfilesrc` publishes the final checksum and the
    /// end-of-stream marker through `base`.
    #[expect(
        dead_code,
        reason = "the mapping holds the region open for the length of the \
element's life, and drop order carries the whole of its work"
    )]
    map: EdmaMmap,
}

impl StaticElement for Cxlfilesrc {
    type Template = CxlfilesrcTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 0;

    fn link_sinks<U>(
        template: &Self::Template,
        _ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let offset = parse_u64(&template.offset, "offset")?;
        let config = parse_transport_config(
            &template.size,
            &template.chunk_size,
            &template.ring_capacity,
            &template.pool_min_chunks,
            &template.timeout_ms,
        )?;
        let fold = FoldKind::parse(&template.fold)?;

        // Map the shared CXL region and lay out a real ePipe slab pool in it.
        let map = map_cxl_path(
            &template.cxl,
            offset,
            config.region_size,
            config.chunk_size,
        )?;
        let base = map.as_mut_ptr();
        let layout = derive_layout(
            base.addr(),
            config.region_size,
            config.chunk_size,
            config.ring_capacity,
            config.pool_min_chunks,
        )?;
        let h = unsafe { header(base) };
        // Hide any persistent previous generation before reformatting the pool.
        h.magic.v.store(0, Ordering::Release);
        let (pool_region, pool_len) = pool_region(base, &layout);
        // SAFETY: `pool_region`/`pool_len` describe a freshly mapped, unaliased
        // shared region at this process's local mapping address.
        let pool = unsafe {
            EPipeBufQueue::create_in(
                pool_region,
                pool_len,
                layout.chunk_size,
                layout.pool_chunks,
            )?
        };

        // Format the handoff header: zero cursors, then publish MAGIC (Release)
        // *after* the pool header is in place, so the consumer's Acquire-load
        // of MAGIC guarantees the pool is ready to attach.
        stamp_header(h, &layout, fold);

        // Hand the mapping to `init` (it owns the lifetime).
        stage_put(map, layout, config.timeout, 0);

        // Return the CXL pool as the output pool: emitted buffers ARE CXL
        // slots.
        Ok([pool])
    }

    async fn init(
        template: &Self::Template,
        _srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        _sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        // Take ownership before any fallible initialization. If parsing or
        // opening the input fails, the map is dropped while the runtime is
        // still active rather than remaining in thread-local staging.
        let StagedRegion {
            map,
            layout,
            timeout,
            run_nonce: _,
        } = stage_take()?;
        let fold = FoldKind::parse(&template.fold)?;

        // open the file to stream
        let options = fs::FileOptions::default().read_only();
        let file = fs::File::open(&template.path, options).await?;
        let size = file.metadata.size;
        let base = map.as_mut_ptr();

        Ok(Self {
            base,
            file: Some(file),
            chunk_size: layout.chunk_size,
            offset: 0,
            size,
            prod: 0,
            csum: fold.seed(),
            fold,
            epoch: 0,
            completed: false,
            layout,
            timeout,
            map,
        })
    }

    async fn call(
        &mut self,
        _srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            base,
            ref mut file,
            chunk_size,
            ref mut offset,
            size,
            ref mut prod,
            ref mut csum,
            fold,
            ref mut epoch,
            ref mut completed,
            layout,
            timeout,
            ..
        } = self;
        let [sink] = sinks;
        let h = unsafe { header(base) };
        let r = unsafe { ring(base, &layout) };

        // done if the file was already closed
        let f = match file.take() {
            Some(file) => file,
            None => return Ok(ElementResult::Consumed),
        };

        // A fresh consumer challenge is the run boundary: a newly granted
        // consumer starts and completes on its own challenge alone, whatever
        // Success record persistent backing retains. This wait also holds a
        // short producer-first stream open until its consumer joins the
        // invocation.
        let deadline = deadline_after(timeout)?;
        while h.run_nonce.v.load(Ordering::Acquire) == 0 {
            if acknowledge_run_nonce(h).is_some() {
                break;
            }
            if Instant::now() >= deadline {
                f.close().await?;
                bail!(
                    TimedOut,
                    "cxlfilesrc: consumer missed the run generation deadline"
                )
            }
            yield_now().await;
        }

        // end-of-stream?
        let remaining = match size.checked_sub_signed(*offset) {
            Some(remaining) if remaining > 0 => remaining,
            _ => {
                f.close().await?;
                let final_bytes = u64::try_from(*offset).unwrap_or(0);
                let run_tag = h.run_nonce.v.load(Ordering::Acquire);
                if run_tag == 0 {
                    bail!(
                        InvalidData,
                        "cxlfilesrc: success has no current run identity"
                    )
                }
                publish_terminal(h, TERMINAL_SUCCESS, *csum, final_bytes);
                record_epipe_success_terminal(EPipeSuccessTerminal {
                    role: EPipeTerminalRole::Producer,
                    run_tag,
                    observed_bytes: final_bytes,
                    fold,
                    fold_value: *csum,
                })?;
                *completed = true;
                return Ok(ElementResult::Fuse);
            }
        };

        // Wait for a free descriptor slot (SPSC flow control). `alloc()` below
        // additionally waits for a free chunk, so the producer stays within
        // the ring.
        loop {
            let cons = h.cons.v.load(Ordering::Acquire);
            if prod.wrapping_sub(cons) < layout.ring_capacity.to_u64() {
                break;
            }
            if Instant::now() >= deadline {
                f.close().await?;
                bail!(TimedOut, "cxlfilesrc: ring full, consumer stalled");
            }
            yield_now().await;
        }

        // Give the next allocation its identity while the global prepare
        // sequence is odd. Allocation (refcount 0 -> 1), the slot-epoch store
        // and the closing even store run back to back, free of awaits. A
        // reverse-scheduled stale consumer therefore observes either the odd
        // interval or the fresh epoch before it claims the slot.
        let publish_epoch = match (*epoch).checked_add(1) {
            Some(value) => value,
            None => {
                bail!(InvalidData, "cxlfilesrc: slot epoch space exhausted")
            }
        };
        *epoch = publish_epoch;
        let et = unsafe { epoch_table(base, &layout) };
        let mut chunk = loop {
            let prepare = begin_epoch_prepare(h)?;
            match sink.try_alloc() {
                Ok(chunk) => {
                    let index = chunk.index();
                    if usize::try_from(index).map_or(true, |i| {
                        i >= layout.pool_chunks || i >= layout.epoch_slots
                    }) {
                        finish_epoch_prepare(h, prepare);
                        bail!(
                            InvalidData,
                            "cxlfilesrc: allocator returned out-of-layout index {index}"
                        )
                    }
                    et[index.to_usize()]
                        .store(publish_epoch, Ordering::Release);
                    finish_epoch_prepare(h, prepare);
                    break chunk;
                }
                Err(_) => {
                    finish_epoch_prepare(h, prepare);
                    if Instant::now() >= deadline {
                        f.close().await?;
                        bail!(
                            TimedOut,
                            "cxlfilesrc: shared pool exhausted, consumer stalled"
                        )
                    }
                    yield_now().await;
                }
            }
        };

        // Read the next file chunk DIRECTLY into the prepared CXL slot. This
        // is the single ingest copy (file -> CXL); the process boundary
        // carries zero copies. The fresh epoch already makes every older
        // descriptor fail closed while these mutable writes occur.
        let cap = chunk.capacity().to_u64();
        let count = chunk_size.to_u64().min(remaining).min(cap);
        let read = f.read_buf(&mut chunk, *offset, count).await?;

        if read == 0 {
            f.close().await?;
            bail!(
                UnexpectedEof,
                "cxlfilesrc: input ended before its declared size"
            )
        }

        // Fold the checksum over the bytes we just read (reads the CXL slot in
        // place), freeze, and hand off by INDEX.
        *csum = fold.fold(*csum, chunk.as_slice());
        let len = chunk.len().to_u64();
        let frozen = chunk.freeze();
        let index = frozen.leak(); // keeps refcount 1; consumer adopts below

        // Publish the descriptor, then bump the producer cursor (Release).
        let desc = &r[(*prod % layout.ring_capacity.to_u64()).to_usize()];
        desc.index.store(index, Ordering::Relaxed);
        desc.len.store(len, Ordering::Relaxed);
        desc.epoch.store(publish_epoch, Ordering::Relaxed);
        *prod = prod.wrapping_add(1);
        h.prod.v.store(*prod, Ordering::Release);

        *offset = offset.saturating_add_unsigned(read);
        *file = Some(f);
        requeue().await;
        // The ring carries the buffer, so the element answers `Consumed`.
        Ok(ElementResult::Consumed)
    }
}

impl Drop for Cxlfilesrc {
    fn drop(&mut self) {
        // A clean EOF publishes Success in `call`. Every other drop path is an
        // error or cancellation and must remain distinguishable from success.
        // Runs before `self.map` drops, so `base` is valid.
        if !self.base.is_null() && !self.completed {
            let h = unsafe { header(self.base) };
            let final_bytes = u64::try_from(self.offset).unwrap_or(0);
            publish_terminal(h, TERMINAL_ABORTED, self.csum, final_bytes);
        }
    }
}

// ---------------------------------------------------------------------------
// cxlsrc / regionsrc — attach by pathname or runtime-granted capability
// ---------------------------------------------------------------------------

fn attach_consumer(
    map: EdmaMmap,
    config: TransportConfig,
    fold: FoldKind,
    element: &str,
    run_nonce: u64,
) -> Result<EPipeBufQueue> {
    let base = map.as_mut_ptr();
    let layout = derive_layout(
        base.addr(),
        config.region_size,
        config.chunk_size,
        config.ring_capacity,
        config.pool_min_chunks,
    )?;

    // link_sinks is synchronous. The producer is a separate process, so it
    // publishes the shared header while this bounded spin waits.
    let h = unsafe { header(base) };
    let run_nonce = run_nonce_before_first_offer(h, run_nonce)?;
    let deadline = deadline_after(config.timeout)?;
    let mut spin_count = 0usize;
    while !offer_run_nonce(h, run_nonce) {
        if Instant::now() >= deadline {
            bail!(
                TimedOut,
                "{element}: producer missed the deadline to acknowledge the fresh run generation"
            )
        }
        if spin_count < 64 {
            ::core::hint::spin_loop();
            spin_count += 1;
        } else {
            // `link_sinks` is synchronous, so it hands the host core back
            // between spins while the producer is absent, for however long the
            // guest-selected timeout runs.
            ::std::thread::yield_now();
            spin_count = 0;
        }
    }
    check_run_nonce(h, run_nonce)?;
    check_header(h, &layout, fold)?;

    let (pool_region, pool_len) = pool_region(base, &layout);
    // SAFETY: the full dynamic layout was derived locally and matched against
    // the producer's Release-published header before attaching.
    let pool = unsafe {
        EPipeBufQueue::attach(
            pool_region,
            pool_len,
            layout.chunk_size,
            layout.pool_chunks,
        )?
    };
    stage_put(map, layout, config.timeout, run_nonce);
    Ok(pool)
}

struct ConsumerCore {
    base: *mut u8,
    cons: u64,
    csum: u64,
    bytes: u64,
    run_nonce: u64,
    fold: FoldKind,
    layout: RegionLayout,
    timeout: Duration,
    /// The eDMA mapping that owns the consumer region's lifetime.
    ///
    /// Declaration order puts the field last, so the region drops once the
    /// consumer publishes its final fold.
    #[expect(
        dead_code,
        reason = "the mapping holds the region open for the length of the \
consumer's life, and drop order carries the whole of its work"
    )]
    map: EdmaMmap,
}

fn init_consumer(fold: FoldKind) -> Result<ConsumerCore> {
    let StagedRegion {
        map,
        layout,
        timeout,
        run_nonce,
    } = stage_take()?;
    let base = map.as_mut_ptr();
    Ok(ConsumerCore {
        base,
        cons: 0,
        csum: fold.seed(),
        bytes: 0,
        run_nonce,
        fold,
        layout,
        timeout,
        map,
    })
}

async fn consumer_call(
    core: &mut ConsumerCore,
    sinks: &mut [EPipeBufQueue; 1],
    element: &str,
) -> Result<ElementResult> {
    let ConsumerCore {
        base,
        cons,
        csum,
        bytes,
        run_nonce,
        fold,
        layout,
        timeout,
        ..
    } = core;
    let [sink] = sinks;
    let h = unsafe { header(*base) };
    let r = unsafe { ring(*base, layout) };
    let deadline = deadline_after(*timeout)?;

    loop {
        check_run_nonce(h, *run_nonce)?;
        let prod = h.prod.v.load(Ordering::Acquire);
        let available = prod.wrapping_sub(*cons);
        if available > layout.ring_capacity.to_u64() {
            bail!(
                InvalidData,
                "{element}: producer cursor exceeds descriptor ring capacity"
            )
        }
        match h.terminal.v.load(Ordering::Acquire) {
            TERMINAL_RUNNING | TERMINAL_SUCCESS => {}
            TERMINAL_ABORTED => {
                let final_bytes = h.final_bytes.v.load(Ordering::Relaxed);
                bail!(
                    ConnectionAborted,
                    "{element}: producer aborted after {final_bytes} bytes"
                )
            }
            value => {
                bail!(InvalidData, "{element}: invalid terminal state {value}")
            }
        }
        if available > 0 {
            let prepare_before = h.prepare_seq.v.load(Ordering::Acquire);
            if prepare_before & 1 != 0 {
                // The producer runs this odd interval free of awaits.
                // Yielding keeps the read clear of the gap between refcount
                // activation and the fresh epoch store.
                yield_now().await;
                continue;
            }

            let desc = &r[(*cons % layout.ring_capacity.to_u64()).to_usize()];
            let index = desc.index.load(Ordering::Relaxed);
            let len = desc.len.load(Ordering::Relaxed);
            let desc_epoch = desc.epoch.load(Ordering::Acquire);
            if len > layout.chunk_size.to_u64() {
                bail!(
                    InvalidData,
                    "{element}: handoff length {len} exceeds chunk-size"
                )
            }
            let index_usize = match usize::try_from(index) {
                Ok(v) if v < layout.pool_chunks && v < layout.epoch_slots => v,
                _ => bail!(
                    InvalidData,
                    "{element}: handoff index {index} is outside the shared layout"
                ),
            };

            let et = unsafe { epoch_table(*base, layout) };
            let live_epoch = et[index_usize].load(Ordering::Acquire);
            if live_epoch != desc_epoch {
                bail!(
                    InvalidData,
                    "{element}: stale handoff: slab index {index} recycled \
                     (descriptor epoch {desc_epoch}, live epoch {live_epoch})"
                )
            }

            // `get_raw` represents the descriptor's existing canonical
            // reference and leaves its count as is. Clone once to claim an
            // independent consumer reference. The second epoch/sequence read
            // decides whether to adopt (drop the raw canonical guard) or roll
            // back (leak it and drop only the temporary clone).
            let raw = match unsafe { sink.get_raw(index, len) } {
                Some(buf) => buf,
                None => bail!(
                    InvalidData,
                    "{element}: stale/invalid handoff index {index}"
                ),
            };
            let claimed = match raw.try_clone() {
                Some(buf) => buf,
                None => {
                    // Put the canonical reference back before rejecting.
                    // `leak` answers with the index it stops holding, and
                    // naming it tells a reader of the rejection which slot the
                    // restore lands on.
                    let restored = raw.leak();
                    bail!(
                        InvalidData,
                        "{element}: claim failed on handoff index {index} \
                         (canonical reference restored on slab index {restored})"
                    )
                }
            };

            let live_epoch_after = et[index_usize].load(Ordering::Acquire);
            let prepare_after = h.prepare_seq.v.load(Ordering::Acquire);
            if live_epoch_after != desc_epoch {
                let restored = raw.leak();
                drop(claimed);
                bail!(
                    InvalidData,
                    "{element}: stale handoff changed during claim: slab index {index} \
                     (descriptor epoch {desc_epoch}, live epoch {live_epoch_after}, \
                     canonical reference restored on slab index {restored})"
                )
            }
            if prepare_after != prepare_before || prepare_after & 1 != 0 {
                // An allocation overlapped the claim. Restore the canonical
                // reference exactly and retry after the short prepare window;
                // the next epoch read decides whether this descriptor itself
                // became stale.
                raw.leak();
                drop(claimed);
                yield_now().await;
                continue;
            }

            // Adopt the transferred canonical reference while retaining the
            // independently claimed guard. The count changes 2 -> 1, so the
            // slot stays live through downstream emission.
            drop(raw);
            let buf = claimed;

            *csum = fold.fold(*csum, buf.as_slice());
            *bytes = match bytes.checked_add(len) {
                Some(value) => value,
                None => bail!(
                    InvalidData,
                    "{element}: observed byte count overflows"
                ),
            };
            *cons = cons.wrapping_add(1);
            h.cons.v.store(*cons, Ordering::Release);
            requeue().await;
            return Ok(ElementResult::Ready(buf));
        }

        if h.prod.v.load(Ordering::Acquire).wrapping_sub(*cons) == 0
            && check_terminal(h, *run_nonce, *csum, *bytes)?
        {
            record_epipe_success_terminal(EPipeSuccessTerminal {
                role: EPipeTerminalRole::Consumer,
                run_tag: *run_nonce,
                observed_bytes: *bytes,
                fold: *fold,
                fold_value: *csum,
            })?;
            return Ok(ElementResult::Fuse);
        }

        if Instant::now() >= deadline {
            bail!(TimedOut, "{element}: producer stalled")
        }
        yield_now().await;
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CxlsrcTemplate {
    /// Shared CXL device (or a backing file for a local check).
    pub cxl: String,
    #[serde(default = "default_offset")]
    pub offset: String,
    #[serde(default = "default_size")]
    pub size: String,
    #[serde(default = "default_chunk", alias = "bs")]
    pub chunk_size: String,
    #[serde(default = "default_ring_capacity")]
    pub ring_capacity: String,
    #[serde(default = "default_pool_min_chunks")]
    pub pool_min_chunks: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: String,
    #[serde(default = "default_fold")]
    pub fold: String,
}

#[static_element]
pub struct Cxlsrc {
    core: ConsumerCore,
}

impl StaticElement for Cxlsrc {
    type Template = CxlsrcTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 0;

    fn link_sinks<U>(
        template: &Self::Template,
        _ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let config = parse_transport_config(
            &template.size,
            &template.chunk_size,
            &template.ring_capacity,
            &template.pool_min_chunks,
            &template.timeout_ms,
        )?;
        let offset = parse_u64(&template.offset, "offset")?;
        let fold = FoldKind::parse(&template.fold)?;
        let map = map_cxl_path(
            &template.cxl,
            offset,
            config.region_size,
            config.chunk_size,
        )?;
        Ok([attach_consumer(
            map,
            config,
            fold,
            "cxlsrc",
            fresh_run_nonce_excluding(0)?,
        )?])
    }

    async fn init(
        template: &Self::Template,
        _srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        _sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        Ok(Self {
            core: init_consumer(FoldKind::parse(&template.fold)?)?,
        })
    }

    async fn call(
        &mut self,
        _srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        consumer_call(&mut self.core, sinks, "cxlsrc").await
    }
}

/// Consumer source whose backing is selected exclusively by a numeric
/// capability installed by the embedding runtime.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RegionsrcTemplate {
    pub capability: String,
    /// Offset relative to the capability's granted base offset.
    #[serde(default = "default_offset")]
    pub offset: String,
    #[serde(default = "default_size")]
    pub size: String,
    #[serde(default = "default_chunk", alias = "bs")]
    pub chunk_size: String,
    #[serde(default = "default_ring_capacity")]
    pub ring_capacity: String,
    #[serde(default = "default_pool_min_chunks")]
    pub pool_min_chunks: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: String,
    #[serde(default = "default_fold")]
    pub fold: String,
}

#[static_element]
pub struct Regionsrc {
    core: ConsumerCore,
}

impl StaticElement for Regionsrc {
    type Template = RegionsrcTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 0;

    fn link_sinks<U>(
        template: &Self::Template,
        _ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let config = parse_transport_config(
            &template.size,
            &template.chunk_size,
            &template.ring_capacity,
            &template.pool_min_chunks,
            &template.timeout_ms,
        )?;
        let capability = parse_u64(&template.capability, "capability")?;
        let relative_offset = parse_u64(&template.offset, "offset")?;
        let fold = FoldKind::parse(&template.fold)?;
        let (map, run_nonce) = map_registered_capability(
            capability,
            relative_offset,
            config.region_size,
            config.chunk_size,
            config.timeout,
        )?;
        Ok([attach_consumer(map, config, fold, "regionsrc", run_nonce)?])
    }

    async fn init(
        template: &Self::Template,
        _srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        _sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        Ok(Self {
            core: init_consumer(FoldKind::parse(&template.fold)?)?,
        })
    }

    async fn call(
        &mut self,
        _srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        consumer_call(&mut self.core, sinks, "regionsrc").await
    }
}
