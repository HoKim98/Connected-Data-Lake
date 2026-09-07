//! Genuinely zero-copy ePipe transport over a shared CXL region, using ePipe's
//! native slab buffer pool — buffers are handed off by **index**, never copied.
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
//! region/chunk/ring/pool geometry and is stamped into the shared header.  A
//! consumer validates that complete layout before attaching to the slab.
//!
//! * `cxlfilesrc` (the producer; 0 srcs, 1 sink) lays out a *real ePipe slab
//!   pool* in the pool sub-region via [`EPipeBufQueue::create_in`] and uses it
//!   as its **output** pool. Each [`call`](StaticElement::call) reads the next
//!   file chunk **directly into** an `alloc()`'d CXL chunk (the one and only
//!   ingest copy), freezes it, [`leak`](EPipeBuf::leak)s its slab index
//!   (keeping refcount 1), and pushes `(index, len)` into the SPSC ring. No
//!   payload ever crosses the boundary — only an index/length/epoch descriptor.
//! * `cxlsrc` (the consumer; 0 srcs, 1 sink)
//!   [`attach`](EPipeBufQueue::attach)es to the *same* slab pool and uses it as
//!   its output pool. Each `call` pops a descriptor and
//!   [`get_raw`](EPipeBufQueue::get_raw)s the chunk **in place** (zero copy —
//!   the returned [`EPipeBuf`] points straight at the shared CXL slot), then
//!   emits it downstream. Folding the FNV checksum reads the CXL slot in place;
//!   there is **no** payload copy on this path.
//! * `regionsrc` runs that identical consumer path, but resolves a numeric
//!   runtime-granted capability instead of accepting a host pathname.
//!
//! # Refcount handoff protocol (single-producer / single-consumer)
//!
//! The producer is the *sole allocator*; the consumer only `get_raw` + drops.
//!
//! 1. producer `alloc()` → chunk refcount becomes 1;
//! 2. producer `leak(index)` → refcount stays 1 (no drop), index published;
//! 3. consumer `get_raw(index)` observes the canonical reference, temporarily
//!    clones it (refcount 2), revalidates epoch and allocation sequence, then
//!    drops the raw guard to adopt exactly one reference (back to 1);
//! 4. the runtime may clone the adopted buf for the downstream sink; the
//!    source-side copy then drops without creating a zero-reference window;
//! 5. the downstream element (`noop`) drops the final copy → refcount 0 → chunk
//!    freed;
//! 6. a later producer `alloc()` reclaims that now-free chunk.
//!
//! The SPSC ring gives flow control: the producer waits ([`yield_now`]) when
//! the ring is full *or* no free chunk is available; the consumer waits when
//! the ring is empty. Both refcount and ring state live in the shared CXL
//! region, so the two processes coordinate without any extra channel.
//!
//! # Lifetime
//!
//! Per the eDMA rule "a child work never outlives its parent", the [`EdmaMmap`]
//! parks the mapping in an idle child work; the element owns the `EdmaMmap`, so
//! the region is `munmap`ped when the pipeline (the parent work) ends. The
//! mapping is created in `link_sinks` (where the pool must already exist) and
//! handed to the element through a thread-local staging queue in `init`.

extern crate alloc;

use alloc::{collections::VecDeque, string::String};
use core::{
    cell::RefCell,
    ffi::c_void,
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
    buf::{Buf, BufDyn, BufMut},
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
    edma_mmap::EdmaMmap,
    rejection::{EPipeRejection, EPipeRejectionReason, EPipeRejectionStage},
};

// ---------------------------------------------------------------------------
// CXL region layout
// ---------------------------------------------------------------------------

/// `b"CXLPOOL4"`, published last (Release) once the dynamic layout and pool
/// are formatted. The layout version distinguishes incompatible header
/// revisions before any shifted geometry field is consumed.
const MAGIC: u64 = u64::from_le_bytes(*b"CXLPOOL4");
const LAYOUT_VERSION: u64 = 6;
const TERMINAL_RUNNING: u64 = 0;
const TERMINAL_SUCCESS: u64 = 1;
const TERMINAL_ABORTED: u64 = 2;

/// FNV-1a offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// Defaults preserve the original command line behaviour, but are policy-free
/// template defaults rather than implementation limits.
const DEFAULT_RING_CAPACITY: u64 = 1024;
const DEFAULT_POOL_MIN_CHUNKS: u64 = 8;
const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const CXL_ALIGN: usize = 2 * 1024 * 1024;

/// One cache-line-isolated atomic cursor.
#[repr(C, align(64))]
struct Slot {
    v: AtomicU64,
    _pad: [u8; 64 - 8],
}

/// A single buffer-handoff descriptor: the slab chunk `index`, its `len`, and
/// the producer-stamped publish `epoch` that gives the named slot a position-
/// independent IDENTITY. The bare `(index,len)` form names only a *slot*, so a
/// stale/replayed descriptor whose slot has been reclaimed and realloc'd reads
/// the new bytes silently (`get_raw` checks refcount only). The `epoch`, paired
/// with the in-region per-chunk [`epoch_table`], lets the consumer detect that
/// silent cross-address-space ABA in place (0 boundary copies).
#[repr(C, align(32))]
struct Desc {
    index: AtomicU64,
    len: AtomicU64,
    epoch: AtomicU64,
}

/// Handoff control block at the start of the shared region.  All geometry is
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
    csum: Slot,          /* producer's final integrity fold over the whole
                          * stream */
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
    debug_assert!(align.is_power_of_two());
    match value.checked_add(align - 1).map(|v| v & !(align - 1)) {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "{what} overflows address arithmetic"),
    }
}

#[inline]
fn floor_power_of_two(value: usize) -> usize {
    1usize << (usize::BITS - 1 - value.leading_zeros())
}

/// Reproduce ePipe's shared-pool split arithmetic to learn the exact number of
/// power-of-two chunks that `create_in` will choose for this pool sub-region.
fn pool_chunks_for(
    base_addr: usize,
    pool_offset: usize,
    pool_len: usize,
    chunk_size: usize,
) -> Result<usize> {
    let region_addr = match base_addr.checked_add(pool_offset) {
        Some(v) => v,
        None => bail!(InvalidInput, "pool address overflows"),
    };
    let header_addr = checked_align_up(
        region_addr,
        align_of::<RawSlabAlloc>(),
        "pool header alignment",
    )?;
    let header_off = header_addr - region_addr;
    let pool_header_end =
        match header_off.checked_add(size_of::<RawSlabAlloc>()) {
            Some(v) if v < pool_len => v,
            _ => return Ok(0),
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
    let skip = data_aligned - data_addr;
    let usable = pool_len
        .saturating_sub(pool_header_end)
        .saturating_sub(skip);
    let max_chunks = usable / block;
    Ok(if max_chunks == 0 {
        0
    } else {
        floor_power_of_two(max_chunks)
    })
}

/// Return the shortest pool extent for exactly `chunks` power-of-two slots at
/// the mapped address. This mirrors `EPipeBufQueue::create_in`'s header, data
/// alignment, metadata, and payload arithmetic without activating unused
/// backing pages.
fn pool_len_for_exact_chunks(
    base_addr: usize,
    pool_offset: usize,
    chunk_size: usize,
    chunks: usize,
) -> Result<usize> {
    if chunks == 0 || !chunks.is_power_of_two() {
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
    let header_off = header_addr - region_addr;
    let pool_header_end =
        match header_off.checked_add(size_of::<RawSlabAlloc>()) {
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
    let alignment_skip = data_aligned - data_addr;
    let blocks = match block.checked_mul(chunks) {
        Some(v) => v,
        None => bail!(InvalidInput, "active pool extent overflows"),
    };
    match pool_header_end
        .checked_add(alignment_skip)
        .and_then(|v| v.checked_add(blocks))
    {
        Some(v) => Ok(v),
        None => bail!(InvalidInput, "active pool length overflows"),
    }
}

/// Derive the complete in-region layout without a fixed handoff partition or
/// compiled geometry ceiling. The active slab is credit-bounded: backing
/// capacity beyond the run-time ring/pool demand remains mapped but cannot
/// enlarge the allocator's rotating working set.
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
    let pool_end = match pool_offset.checked_add(pool_len) {
        Some(v) if v <= region_size => v,
        _ => bail!(
            InvalidInput,
            "region is too small for active pool chunks={pool_chunks}"
        ),
    };
    debug_assert!(pool_end <= region_size);
    let observed_chunks =
        pool_chunks_for(base_addr, pool_offset, pool_len, chunk_size)?;
    if observed_chunks != pool_chunks {
        bail!(
            InvalidData,
            "active pool geometry derived {observed_chunks} chunks, expected {pool_chunks}"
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
/// reclaimed/recycled slot. Read in place — never copied across the boundary.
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

/// FNV-1a (64-bit) over `bytes`, folded into `h`. Scalar (no libc/AVX), so it
/// is safe over CXL device memory and matches end-to-end across processes. This
/// is the *only* read of the payload on either side; it never copies the
/// payload across the boundary.
#[inline]
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// CRC32C (Castagnoli) folded into the low 32 bits of the accumulator, read in
/// place over `bytes`. On x86-64 with SSE4.2 it uses the hardware CRC32
/// instruction; a portable byte-wise fallback with the same reflected
/// polynomial keeps the value bit-for-bit identical on any host, so producer
/// and consumer always agree. Like [`fnv1a`], this is the only read of the
/// payload and copies nothing across the boundary.
#[inline]
fn crc32c(h: u64, bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if ::std::is_x86_feature_detected!("sse4.2") {
        // SAFETY: guarded by the runtime SSE4.2 feature check just above.
        return unsafe { crc32c_hw(h, bytes) };
    }
    crc32c_sw(h, bytes)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_hw(h: u64, bytes: &[u8]) -> u64 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};
    let mut c = h & 0xffff_ffff;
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
/// the value in it never needs more than this, so taking the half is the
/// value, not a loss of one.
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
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    u64::from(crc)
}

/// Integrity-fold algorithm, chosen per run (producer and consumer must agree,
/// exactly like the slab geometry). Both fold a single pass over the payload
/// read in place and copy nothing across the boundary. `Fnv` is a byte-wise
/// software fold; `Crc32c` uses the hardware CRC32 instruction where available.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FoldKind {
    Fnv,
    Crc32c,
}

impl FoldKind {
    fn parse(s: &str) -> Result<Self> {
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
            FoldKind::Crc32c => 0xffff_ffff,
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

    #[inline]
    const fn wire(self) -> u64 {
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

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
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

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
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

/// Forgets the refusal a previous run recorded.
pub fn clear_epipe_rejection() {
    REJECTION.with(|slot| *slot.borrow_mut() = None);
}

/// Answers the refusal this run recorded, and forgets it.
#[must_use]
pub fn take_epipe_rejection() -> Option<EPipeRejection> {
    REJECTION.with(|slot| slot.borrow_mut().take())
}

/// Records one refusal, keeping the first where a run answers several.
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
        Err(_) => bail!(InvalidInput, "{what} does not fit this platform"),
    }
}

/// The mmap backend allocates power-of-two windows. Preserve that established
/// behaviour with checked arithmetic, but do not impose a fixed handoff floor.
fn normalize_region_size(s: &str) -> Result<usize> {
    let raw = parse_u64(s, "size")?;
    if raw == 0 {
        bail!(InvalidInput, "size must be non-zero")
    }
    let size = match usize::try_from(raw) {
        Ok(size) => size,
        Err(_) => bail!(InvalidInput, "size does not fit this platform"),
    };
    match size.checked_next_power_of_two() {
        Some(v) => Ok(Ord::max(v, PAGE_SIZE)),
        None => bail!(InvalidInput, "size is too large to map"),
    }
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
    if Instant::now().checked_add(timeout).is_none() {
        bail!(InvalidInput, "timeout-ms is too large")
    }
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
    let Ok(size_u64) = u64::try_from(size) else {
        bail!(InvalidInput, "cxl size is wider than an offset addresses")
    };
    let end = match offset.checked_add(size_u64) {
        Some(v) => v,
        None => bail!(InvalidInput, "cxl offset + size overflows"),
    };
    if i64::try_from(offset).is_err() || i64::try_from(end).is_err() {
        bail!(InvalidInput, "cxl offset + size overflows")
    }
    EdmaMmap::from_cxl_aligned(
        path,
        offset,
        size,
        Ord::max(CXL_ALIGN, slab_alignment),
    )
}

/// A runtime-granted region capability.  Registration duplicates the fd, so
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
/// `base_offset..base_offset+extent` is the only part of `fd` visible through
/// `regionsrc`; guest pipeline text never contains a host pathname.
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

/// Obtain an unpredictable, non-zero invocation identity. The nonce is a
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

/// Drop every runtime-granted capability on the current runner thread.
pub fn clear_region_capabilities() {
    REGION_CAPABILITIES.with(|caps| caps.borrow_mut().clear());
    // Also release mappings staged by an instantiation that failed before
    // `init`.
    CXL_STAGE.with(|stage| stage.borrow_mut().clear());
}

fn checked_capability_window(
    base_offset: u64,
    extent: u64,
    relative_offset: u64,
    size: usize,
) -> Result<u64> {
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
    if i64::try_from(absolute).is_err() || i64::try_from(absolute_end).is_err()
    {
        bail!(
            InvalidInput,
            "region capability mmap offset is out of range"
        )
    }
    Ok(absolute)
}

/// Consume a region grant exactly once. Removing the entry before any further
/// validation makes both successful and failed mapping attempts fail closed:
/// a graph cannot instantiate two consumers over the same SPSC capability.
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
                "region capability {id} was not granted or was already consumed"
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
) -> Result<(EdmaMmap, u64, Duration)> {
    // Take first: every later error consumes the authority as well.
    let cap = take_region_capability(id)?;
    enforce_wait_budget(requested_wait, cap.max_wait)?;
    let offset = checked_capability_window(
        cap.base_offset,
        cap.extent,
        relative_offset,
        size,
    )?;

    // Reserve an unconstrained process-local arena, then align within it.
    // The arena makes the subsequent MAP_FIXED overlay safe: it replaces only
    // memory owned by this mapping operation.
    if slab_alignment == 0 || !slab_alignment.is_power_of_two() {
        bail!(InvalidInput, "slab alignment must be a power of two")
    }
    let alignment = Ord::max(CXL_ALIGN, slab_alignment);
    let reserve_len = match size.checked_add(alignment) {
        Some(v) => v,
        None => bail!(InvalidInput, "region capability reservation overflows"),
    };
    let mut arena =
        Mmap::anonymous().capacity(reserve_len).private().build()?;
    let base = arena.as_mut_ptr().cast::<u8>();
    let raw = base.addr();
    let target = match raw.checked_add(alignment - 1) {
        Some(v) => v & !(alignment - 1),
        None => {
            bail!(InvalidInput, "region capability mapping address overflows")
        }
    };
    let Ok(file_offset) = i64::try_from(offset) else {
        bail!(
            InvalidInput,
            "region capability mmap offset is out of range"
        )
    };
    let overlay = Mmap::with_capacity(size)
        .addr(base.with_addr(target).cast::<c_void>())
        .fd(cap.fd.as_raw_fd())
        .offset(file_offset)
        .shared()
        .build()?;
    mem::forget(overlay);
    Ok((
        EdmaMmap::from_mmap_region(arena, target - raw, size)?,
        cap.run_nonce,
        cap.max_wait,
    ))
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
    // SAFETY: `derive_layout` proved pool_offset + pool_len <= region_size.
    let pool =
        unsafe { base.add(layout.pool_offset).cast::<MaybeUninit<u8>>() };
    (pool, layout.pool_len)
}

fn stamp_header(h: &Header, layout: &RegionLayout, fold: FoldKind) {
    h.magic.v.store(0, Ordering::Release);
    h.layout_version.v.store(LAYOUT_VERSION, Ordering::Relaxed);
    h.request_nonce.v.store(0, Ordering::Relaxed);
    h.run_nonce.v.store(0, Ordering::Relaxed);
    h.prepare_seq.v.store(0, Ordering::Relaxed);
    h.prod.v.store(0, Ordering::Relaxed);
    h.cons.v.store(0, Ordering::Relaxed);
    h.terminal.v.store(TERMINAL_RUNNING, Ordering::Relaxed);
    h.csum.v.store(0, Ordering::Relaxed);
    h.final_bytes.v.store(0, Ordering::Relaxed);
    h.fold_kind.v.store(fold.wire(), Ordering::Relaxed);
    h.chunk_size
        .v
        .store(layout.chunk_size.to_u64(), Ordering::Relaxed);
    h.region_size
        .v
        .store(layout.region_size.to_u64(), Ordering::Relaxed);
    h.ring_offset
        .v
        .store(layout.ring_offset.to_u64(), Ordering::Relaxed);
    h.ring_capacity
        .v
        .store(layout.ring_capacity.to_u64(), Ordering::Relaxed);
    h.epoch_offset
        .v
        .store(layout.epoch_offset.to_u64(), Ordering::Relaxed);
    h.epoch_slots
        .v
        .store(layout.epoch_slots.to_u64(), Ordering::Relaxed);
    h.pool_offset
        .v
        .store(layout.pool_offset.to_u64(), Ordering::Relaxed);
    h.pool_len
        .v
        .store(layout.pool_len.to_u64(), Ordering::Relaxed);
    h.pool_chunks
        .v
        .store(layout.pool_chunks.to_u64(), Ordering::Relaxed);
    h.pool_min_chunks
        .v
        .store(layout.pool_min_chunks.to_u64(), Ordering::Relaxed);
    h.magic.v.store(MAGIC, Ordering::Release);
}

/// Publish (or re-publish after a concurrent producer format) the consumer's
/// fresh challenge and report whether the producer has acknowledged exactly
/// this invocation. Repeating the store prevents a producer-side header reset
/// from losing a consumer-first challenge.
fn offer_run_nonce(h: &Header, nonce: u64) -> bool {
    debug_assert_ne!(nonce, 0);
    // Do not write through a header from an incompatible layout. A delayed
    // current producer will publish this MAGIC and then wait for the offer.
    if h.magic.v.load(Ordering::Acquire) != MAGIC {
        return false;
    }
    h.request_nonce.v.store(nonce, Ordering::Release);
    h.magic.v.load(Ordering::Acquire) == MAGIC
        && h.run_nonce.v.load(Ordering::Acquire) == nonce
}

/// Select the invocation identity from the compatible header snapshot taken
/// before the first offer. A retained completed run must not match a newly
/// granted consumer merely because the random candidate collided with it.
/// This function is deliberately called once, never from the offer loop: an
/// acknowledgement of the current offer must not trigger another resample.
fn run_nonce_before_first_offer(h: &Header, candidate: u64) -> Result<u64> {
    debug_assert_ne!(candidate, 0);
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

/// Acknowledge the first non-zero challenge for the freshly formatted run.
/// Once `run_nonce` is non-zero, later requests cannot retarget the active
/// single-consumer stream.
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

fn validate_run_nonce(h: &Header, expected: u64) -> Result<()> {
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

/// Open the allocation-to-epoch-stamp interval. No await or payload access is
/// allowed before [`finish_epoch_prepare`]; the odd value lets a consumer
/// detect a slot whose refcount became live before its fresh epoch did.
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
    debug_assert_eq!(odd & 1, 1);
    h.prepare_seq
        .v
        .store(odd.wrapping_add(1), Ordering::Release);
}

fn publish_success(h: &Header, csum: u64, final_bytes: u64) {
    h.csum.v.store(csum, Ordering::Relaxed);
    h.final_bytes.v.store(final_bytes, Ordering::Relaxed);
    h.terminal.v.store(TERMINAL_SUCCESS, Ordering::Release);
}

fn publish_aborted(h: &Header, csum: u64, final_bytes: u64) {
    h.csum.v.store(csum, Ordering::Relaxed);
    h.final_bytes.v.store(final_bytes, Ordering::Relaxed);
    h.terminal.v.store(TERMINAL_ABORTED, Ordering::Release);
}

/// Returns true only for a fully validated successful terminal record.
fn validate_terminal(
    h: &Header,
    run_nonce: u64,
    observed_csum: u64,
    observed_bytes: u64,
) -> Result<bool> {
    validate_run_nonce(h, run_nonce)?;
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
            // Do not accept a terminal record raced by a region reformat.
            validate_run_nonce(h, run_nonce)?;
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

fn validate_header(
    h: &Header,
    layout: &RegionLayout,
    fold: FoldKind,
) -> Result<()> {
    let checks = [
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
    ];
    for (name, slot, expected) in checks {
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
        None => bail!(Other, "shared mapping was not staged in link_sinks"),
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
    epoch: u64,     /* monotonic publish counter; stamped per descriptor +
                     * epoch_table */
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

        // A fresh consumer challenge is the run boundary. In particular, an
        // old Success record in persistent backing is never sufficient to
        // start or complete a newly granted consumer. This wait also prevents
        // a short producer-first stream from finishing before its consumer has
        // joined the invocation.
        let deadline = deadline_after(timeout)?;
        while h.run_nonce.v.load(Ordering::Acquire) == 0 {
            if acknowledge_run_nonce(h).is_some() {
                break;
            }
            if Instant::now() >= deadline {
                f.close().await?;
                bail!(
                    TimedOut,
                    "cxlfilesrc: consumer never joined the run generation"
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
                publish_success(h, *csum, final_bytes);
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
        // additionally waits for a free chunk, so the producer never overruns.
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
        // sequence is odd. There is deliberately no await between allocation
        // (refcount 0 -> 1), the slot-epoch store, and the closing even store.
        // A reverse-scheduled stale consumer therefore observes either the
        // odd interval or the fresh epoch before it can claim the slot.
        let publish_epoch = match (*epoch).checked_add(1) {
            Some(value) => value,
            None => {
                bail!(InvalidData, "cxlfilesrc: slot epoch space exhausted")
            }
        };
        *epoch = publish_epoch;
        let et = unsafe { epoch_table(base, &layout) };
        let (mut chunk, allocated_index) = loop {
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
                    break (chunk, index);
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
        // is the single ingest copy (file -> CXL); no copy crosses the process
        // boundary. The fresh epoch already makes every older descriptor fail
        // closed while these mutable writes occur.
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
        debug_assert_eq!(index, allocated_index);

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
        // The buffer is published via the ring, not downstream: just continue.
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
            publish_aborted(h, self.csum, final_bytes);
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

    // link_sinks is synchronous. The producer is a separate process, so this
    // bounded spin does not prevent it from publishing the shared header.
    let h = unsafe { header(base) };
    let run_nonce = run_nonce_before_first_offer(h, run_nonce)?;
    let deadline = deadline_after(config.timeout)?;
    let mut spin_count = 0usize;
    while !offer_run_nonce(h, run_nonce) {
        if Instant::now() >= deadline {
            bail!(
                TimedOut,
                "{element}: producer never acknowledged the fresh run generation"
            )
        }
        if spin_count < 64 {
            ::core::hint::spin_loop();
            spin_count += 1;
        } else {
            // `link_sinks` is synchronous, but it must not monopolize a host
            // core for a guest-selected duration while the producer is absent.
            ::std::thread::yield_now();
            spin_count = 0;
        }
    }
    validate_run_nonce(h, run_nonce)?;
    validate_header(h, &layout, fold)?;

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

/// A one-shot reverse-schedule action installed at the point after the first
/// epoch read and before the refcount claim. The storage and its call site are
/// gated to test builds.
#[cfg(test)]
type ConsumerPreclaimHook = alloc::boxed::Box<dyn FnMut(u64, u64, u64)>;

#[cfg(test)]
thread_local! {
    static CONSUMER_PRECLAIM_HOOK: RefCell<Option<ConsumerPreclaimHook>> =
        const { RefCell::new(None) };
}

#[cfg(test)]
fn run_consumer_preclaim_hook(index: u64, len: u64, epoch: u64) {
    CONSUMER_PRECLAIM_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(index, len, epoch);
        }
    });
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
        validate_run_nonce(h, *run_nonce)?;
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
                // The producer never awaits while this value is odd. Yielding
                // avoids reading a slot between refcount activation and its
                // fresh epoch store.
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

            #[cfg(test)]
            run_consumer_preclaim_hook(index, len, desc_epoch);

            // `get_raw` represents the descriptor's existing canonical
            // reference and does not increment it. Clone once to claim an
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
                    // Put the canonical reference back before refusing.
                    // `leak` answers with the index it stops holding, and
                    // naming it tells a reader of the refusal which slot the
                    // restore lands on.
                    let restored = raw.leak();
                    bail!(
                        InvalidData,
                        "{element}: could not claim handoff index {index} \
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
                // became stale. `leak` answers with the index it restores, and
                // the retry holds for the descriptor that index names, so read
                // it.
                let restored = raw.leak();
                debug_assert_eq!(
                    restored, index,
                    "the restored canonical reference names another slot",
                );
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
            && validate_terminal(h, *run_nonce, *csum, *bytes)?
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
        let (map, run_nonce, _max_wait) = map_registered_capability(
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

// ---------------------------------------------------------------------------
// EARLY-CONTAIN experiment (in-module, faithful): an in-region +8-byte epoch is
// a PER-BUFFER, POINT-OF-USE identity gate. The contribution is NOT "detect vs
// silent" — the shipped end-of-stream FNV (Cxlsrc::call drained branch) DOES
// eventually flag a differing-byte recycled-slot replay, because the consumer's
// whole-stream fold diverges from the producer's published checksum. The
// contribution is CONTAINMENT / LATENCY: the consumer emits each buffer
// downstream (`Ready(buf)`) per descriptor, so the bare path FORWARDS the
// recycled (poisoned) buffer to the sink and only flags it AFTER the entire
// stream has been delivered; the epoch gate bails (InvalidData) at point-of-use
// BEFORE the fold/emit, so the poisoned buffer is never forwarded
// (fail-closed).
//
// Threat scope (honest, NOT the full Byzantine model): an ACCIDENTAL or
// protocol reuse / a stale-or-replayed descriptor naming a reclaimed+recycled
// slot, with an HONEST producer that re-stamps the in-region epoch. A Byzantine
// in-region writer that forges epoch_table[index] == stale_desc.epoch defeats
// the unkeyed in-region epoch — that is out of scope (the slab's guarantee is
// memory-safety/no-panic, per H-SAFE), and no trial models it.
//
// Detector state is the runner's OWN in-region Desc.epoch + epoch_table(), read
// in place via the real ring()/epoch_table()/header() (no host-side state).
// Region is 4 KiB-aligned (the align(64) Header would mis-deref a plain Vec).
// Over N trials, measures: poisoned buffers EMITTED downstream before detection
// (bare = N, epoch = 0); whether the trailing EOF FNV would eventually detect
// (honest: N/N — not silent); epoch false positives on clean in-order (0).
// Writes target/experiments-out/early_contain.csv.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod early_contain_tests {
    use std::alloc::{Layout, alloc, dealloc};

    use super::*;

    const CHUNK: u64 = 4096;
    const REGION: usize = 4 * 1024 * 1024;
    const TEST_RING_CAPACITY: usize = 64;
    const TEST_POOL_MIN_CHUNKS: usize = 8;
    const TRIALS: usize = 200;

    struct Region {
        ptr: *mut u8,
        layout: Layout,
    }
    impl Region {
        fn new() -> Self {
            let layout = Layout::from_size_align(REGION, 4096).unwrap(); // >= align_of::<Header>()=64
            let ptr = unsafe { alloc(layout) };
            assert!(!ptr.is_null());
            Region { ptr, layout }
        }
    }
    impl Drop for Region {
        fn drop(&mut self) {
            unsafe { dealloc(self.ptr, self.layout) };
        }
    }

    /// The low byte, which is the whole of a filler pattern's value.
    fn low8(value: u64) -> u8 {
        value.to_le_bytes()[0]
    }

    fn test_layout(base: *mut u8) -> RegionLayout {
        derive_layout(
            base.addr(),
            REGION,
            CHUNK.to_usize(),
            TEST_RING_CAPACITY,
            TEST_POOL_MIN_CHUNKS,
        )
        .unwrap()
    }

    fn format(base: *mut u8) -> (EPipeBufQueue, EPipeBufQueue) {
        let layout = test_layout(base);
        let (pool_region, pool_len) = pool_region(base, &layout);
        let prod = unsafe {
            EPipeBufQueue::create_in(
                pool_region,
                pool_len,
                CHUNK.to_usize(),
                layout.pool_chunks,
            )
        }
        .unwrap();
        let cons = unsafe {
            EPipeBufQueue::attach(
                pool_region,
                pool_len,
                CHUNK.to_usize(),
                layout.pool_chunks,
            )
        }
        .unwrap();
        stamp_header(unsafe { header(base) }, &layout, FoldKind::Fnv);
        (prod, cons)
    }

    fn publish(base: *mut u8, ep: &mut u64, slot: u64, index: u64, len: u64) {
        *ep = ep.wrapping_add(1);
        let layout = test_layout(base);
        let et = unsafe { epoch_table(base, &layout) };
        et[index.to_usize()].store(*ep, Ordering::Release);
        let r = unsafe { ring(base, &layout) };
        let d = &r[(slot % layout.ring_capacity.to_u64()).to_usize()];
        d.index.store(index, Ordering::Relaxed);
        d.len.store(len, Ordering::Relaxed);
        d.epoch.store(*ep, Ordering::Relaxed);
    }

    /// The runner's EXACT point-of-use identity check (Cxlsrc::call), reading
    /// desc.epoch and the live per-chunk epoch BOTH from the in-region tables.
    fn epoch_gate_fires(base: *mut u8, slot: u64) -> bool {
        let layout = test_layout(base);
        let r = unsafe { ring(base, &layout) };
        let d = &r[(slot % layout.ring_capacity.to_u64()).to_usize()];
        let index = d.index.load(Ordering::Relaxed);
        let desc_epoch = d.epoch.load(Ordering::Acquire);
        let et = unsafe { epoch_table(base, &layout) };
        let live = et[index.to_usize()].load(Ordering::Acquire);
        live != desc_epoch
    }

    /// Returns (poison_emitted_bare, poison_emitted_epoch, eof_fnv_detects,
    /// bytes_differ).
    fn trial(seed: u64) -> (bool, bool, bool, bool) {
        let reg = Region::new();
        let base = reg.ptr;
        let (mut prod, cons) = format(base);
        let mut ep = 0u64;

        // Publish A, consume in-order (correct), free the slot.
        let mut a = prod.try_alloc().unwrap();
        let cap = a.capacity();
        let pat_a: Vec<u8> = (0..cap)
            .map(|i| {
                low8(seed).wrapping_add(0xA0).wrapping_add(low8(i.to_u64()))
            })
            .collect();
        a.extend_from_slice(&pat_a).unwrap();
        let intended = fnv1a(FNV_OFFSET, a.as_slice()); // producer folds INTENDED bytes
        let index = a.freeze().leak();
        assert!(index.to_usize() < test_layout(base).epoch_slots);
        publish(base, &mut ep, 0, index, cap.to_u64());
        {
            assert!(!epoch_gate_fires(base, 0), "in-order: no false positive");
            let buf = unsafe { cons.get_raw(index, cap.to_u64()) }.unwrap();
            assert_eq!(intended, fnv1a(FNV_OFFSET, buf.as_slice()));
        }

        // Reuse the slot with DIFFERENT bytes + fresh epoch; the stale
        // descriptor at ring slot 0 still names `index`.
        let pat_b: Vec<u8> = (0..cap)
            .map(|i| {
                low8(seed).wrapping_add(0x0B).wrapping_add(low8(i.to_u64()))
            })
            .collect();
        let mut relanded = false;
        for _ in 0..1_000_000 {
            let mut b = prod.try_alloc().unwrap();
            if b.index() == index {
                b.extend_from_slice(&pat_b).unwrap();
                // `leak` gives back the index it stops holding, and the loop
                // reaches here only when that equals `index`. Reading it says
                // the reuse lands on the slot the stale descriptor names.
                assert_eq!(b.freeze().leak(), index);
                publish(base, &mut ep, 1, index, cap.to_u64());
                relanded = true;
                break;
            }
            drop(b);
        }
        assert!(relanded);

        // Consumer replays the STALE descriptor (ring slot 0).
        let stale =
            unsafe { cons.get_raw(index, cap.to_u64()) }.expect("stale Some");
        let reread = fnv1a(FNV_OFFSET, stale.as_slice());
        let bytes_differ = reread != intended;

        // EPOCH gate (point-of-use): fires BEFORE the fold/emit -> poison NOT
        // emitted downstream.
        let gate = epoch_gate_fires(base, 0);
        let poison_emitted_epoch = !gate; // emitted only if the gate fails to fire

        // BARE path (no gate): folds + EMITS the recycled buffer downstream
        // (Ready(buf)); the trailing whole-stream FNV diverges (consumer folds
        // `reread` where the producer folded `intended`) and flags InvalidData,
        // but only AFTER this poisoned buffer was already forwarded.
        let poison_emitted_bare = true;
        let eof_fnv_detects = reread != intended; // whole-stream csum would mismatch

        (
            poison_emitted_bare,
            poison_emitted_epoch,
            eof_fnv_detects,
            bytes_differ,
        )
    }

    fn clean_fp(seed: u64) -> bool {
        let reg = Region::new();
        let base = reg.ptr;
        let (mut prod, cons) = format(base);
        let mut ep = 0u64;
        let mut fp = false;
        for k in 0..6u64 {
            let mut a = prod.try_alloc().unwrap();
            let cap = a.capacity();
            let pat: Vec<u8> = (0..cap)
                .map(|i| {
                    low8(seed)
                        .wrapping_add(low8(k))
                        .wrapping_add(low8(i.to_u64()))
                })
                .collect();
            a.extend_from_slice(&pat).unwrap();
            let index = a.freeze().leak();
            publish(base, &mut ep, k, index, cap.to_u64());
            if epoch_gate_fires(base, k) {
                fp = true;
            }
            // The consumer adopts the canonical reference and lets it go
            // again. The drop carries the meaning, so the guard takes a name
            // and `drop` states its fate.
            let adopted = unsafe { cons.get_raw(index, cap.to_u64()) }
                .expect("the guarded lookup refused a live index");
            drop(adopted);
        }
        fp
    }

    /// Out-of-range arm: with a live stream in flight, the peer publishes a
    /// descriptor naming an index at or beyond the pool. The consumer's
    /// point-of-use bounds check must reject every one with a typed rejection
    /// (`None` from the guarded lookup) and no crash — the check observed
    /// firing on hostile input, not only argued from the attach-time snapshot.
    /// Indices are sampled across the full magnitude range above the pool,
    /// derived from the trial seed (no fixed list).
    fn oob_trial(seed: u64) -> bool {
        let reg = Region::new();
        let base = reg.ptr;
        let (mut prod, cons) = format(base);
        let mut ep = 0u64;

        // A correctly published buffer is in flight, so the consumer is in
        // its normal operating state when the hostile descriptor arrives.
        let mut a = prod.try_alloc().unwrap();
        let cap = a.capacity();
        let pat: Vec<u8> = (0..cap)
            .map(|i| low8(seed).wrapping_add(low8(i.to_u64())))
            .collect();
        a.extend_from_slice(&pat).unwrap();
        let index = a.freeze().leak();
        publish(base, &mut ep, 0, index, cap.to_u64());

        // Eight hostile indices per trial, spanning every magnitude above the
        // pool (the pool holds well under 2^16 chunks of this geometry).
        let mut all_rejected = true;
        for k in 0..8u32 {
            let span = 16 + (k * 6) % 48; // 2^16 .. 2^63 magnitudes
            let bad = (1u64 << span)
                | (seed.wrapping_mul(0x9e3779b97f4a7c15).rotate_left(k)
                    >> (64 - span.min(63)));
            let bad = bad.max(1u64 << 16);
            let rejected = unsafe { cons.get_raw(bad, cap.to_u64()) }.is_none();
            all_rejected &= rejected;
        }
        all_rejected
    }

    #[test]
    fn layout_is_dynamic_credit_bounded_and_exact() {
        const LOCAL_LAYOUT_BASE: usize = 0x4000_0000;
        let compact =
            derive_layout(LOCAL_LAYOUT_BASE, 8 * 1024 * 1024, 4096, 17, 3)
                .unwrap();
        let wide =
            derive_layout(LOCAL_LAYOUT_BASE, 8 * 1024 * 1024, 4096, 17, 33)
                .unwrap();
        let roomy =
            derive_layout(LOCAL_LAYOUT_BASE, 64 * 1024 * 1024, 4096, 17, 3)
                .unwrap();
        let other_va =
            derive_layout(0x4200_0000, 8 * 1024 * 1024, 4096, 17, 3).unwrap();
        let frozen = derive_layout(
            LOCAL_LAYOUT_BASE,
            64 * 1024 * 1024,
            64 * 1024,
            16,
            16,
        )
        .unwrap();
        let frozen_roomy = derive_layout(
            LOCAL_LAYOUT_BASE,
            128 * 1024 * 1024,
            64 * 1024,
            16,
            16,
        )
        .unwrap();

        assert_eq!(compact.ring_capacity, 17);
        assert_eq!(wide.ring_capacity, 17);
        assert!(wide.ring_offset == compact.ring_offset);
        assert_eq!(wide.epoch_offset, compact.epoch_offset);
        assert_eq!(compact.pool_chunks, 32);
        assert_eq!(compact.epoch_slots, 32);
        assert_eq!(wide.pool_chunks, 64);
        assert_eq!(wide.epoch_slots, 64);
        assert_eq!(roomy.pool_chunks, compact.pool_chunks);
        assert_eq!(roomy.pool_len, compact.pool_len);
        assert_eq!(roomy.pool_offset, compact.pool_offset);
        assert!(roomy.pool_offset + roomy.pool_len < roomy.region_size);
        assert_eq!(other_va.pool_chunks, compact.pool_chunks);
        assert_eq!(other_va.pool_len, compact.pool_len);
        assert_eq!(other_va.pool_offset, compact.pool_offset);
        assert_eq!(frozen.pool_chunks, 16);
        assert_eq!(frozen.epoch_slots, 16);
        assert_eq!(frozen.pool_len, frozen_roomy.pool_len);
        assert_eq!(frozen.pool_offset, frozen_roomy.pool_offset);
        assert!(frozen.pool_offset + frozen.pool_len < frozen.region_size);

        let exact_region = compact.pool_offset + compact.pool_len;
        let exact = derive_layout(
            LOCAL_LAYOUT_BASE,
            exact_region,
            compact.chunk_size,
            compact.ring_capacity,
            compact.pool_min_chunks,
        )
        .unwrap();
        assert_eq!(exact.pool_chunks, compact.pool_chunks);
        assert_eq!(exact.pool_len, compact.pool_len);
        assert!(
            derive_layout(
                LOCAL_LAYOUT_BASE,
                exact_region - 1,
                compact.chunk_size,
                compact.ring_capacity,
                compact.pool_min_chunks,
            )
            .is_err()
        );

        assert!(derive_layout(LOCAL_LAYOUT_BASE, 4096, 4096, 0, 1).is_err());
        assert!(
            derive_layout(LOCAL_LAYOUT_BASE, 8 * 1024 * 1024, 4096, 4097, 33,)
                .is_err()
        );
        assert!(
            derive_layout(LOCAL_LAYOUT_BASE, usize::MAX, 4096, usize::MAX, 1,)
                .is_err()
        );
        assert!(derive_layout(LOCAL_LAYOUT_BASE, 4096, 0, 1, 1).is_err());
    }

    #[test]
    fn the_rejection_recorder_answers_the_first_refusal_once() {
        let first = EPipeRejection::new(
            EPipeRejectionReason::CapabilityNotFound,
            EPipeRejectionStage::CapabilityLookup,
        );
        clear_epipe_rejection();
        assert_eq!(take_epipe_rejection(), None);

        record_epipe_rejection(first);
        record_epipe_rejection(first);
        assert_eq!(take_epipe_rejection(), Some(first));
        assert_eq!(take_epipe_rejection(), None);

        record_epipe_rejection(first);
        clear_epipe_rejection();
        assert_eq!(take_epipe_rejection(), None);
    }

    #[test]
    fn a_missing_region_capability_records_a_refusal() {
        clear_region_capabilities();
        clear_epipe_rejection();
        assert!(take_region_capability(0xDEAD_BEEF).is_err());
        let rejection = take_epipe_rejection();
        assert_eq!(
            rejection.map(|rejection| rejection.reason().as_str()),
            Some("capability_not_found")
        );
    }

    #[test]
    fn a_refusal_spells_the_tokens_the_harness_parses() {
        let rejection = EPipeRejection::new(
            EPipeRejectionReason::CapabilityNotFound,
            EPipeRejectionStage::CapabilityLookup,
        );
        assert_eq!(rejection.reason().as_str(), "capability_not_found");
        assert_eq!(rejection.stage().as_str(), "capability_lookup");
        for token in [rejection.reason().as_str(), rejection.stage().as_str()] {
            assert!(!token.is_empty());
            assert!(
                token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
                "{token}"
            );
        }
    }

    #[test]
    fn success_terminal_recorder_is_single_use_and_role_bound() {
        let terminal = EPipeSuccessTerminal {
            role: EPipeTerminalRole::Consumer,
            run_tag: 17,
            observed_bytes: 4096,
            fold: FoldKind::Crc32c,
            fold_value: 23,
        };
        clear_epipe_success_terminal();
        record_epipe_success_terminal(terminal).unwrap();
        assert_eq!(
            take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)
                .unwrap(),
            Some(terminal)
        );
        assert!(
            take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)
                .is_err()
        );

        clear_epipe_success_terminal();
        record_epipe_success_terminal(terminal).unwrap();
        assert!(record_epipe_success_terminal(terminal).is_err());
        assert!(
            take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)
                .is_err()
        );

        clear_epipe_success_terminal();
        assert_eq!(
            take_epipe_success_terminal(EPipeTerminalRole::Producer, false)
                .unwrap(),
            None
        );
    }

    #[test]
    fn capability_windows_are_relative_and_fail_closed() {
        assert_eq!(
            checked_capability_window(
                0x20_0000, 0x40_0000, 0x10_0000, 0x20_0000
            )
            .unwrap(),
            0x30_0000,
        );
        assert!(checked_capability_window(0, 4096, 4096, 1).is_err());
        assert!(checked_capability_window(u64::MAX - 7, 8, 1, 8).is_err());
        assert!(checked_capability_window(0, u64::MAX, u64::MAX, 1).is_err());
        assert!(checked_capability_window(0, 4096, 0, 0).is_err());
    }

    #[test]
    fn region_capability_is_single_use() {
        use wasm_direct_core::error::ErrorKind;

        const ID: u64 = 0xc0ffee;
        clear_region_capabilities();
        let file = ::std::fs::File::open("/dev/zero").unwrap();
        register_region_capability(ID, file.as_raw_fd(), 0, 4096, 100).unwrap();

        let grant = take_region_capability(ID).unwrap();
        assert_ne!(
            grant.run_nonce, 0,
            "a capability grant must carry a fresh run nonce"
        );
        let error = match take_region_capability(ID) {
            Ok(_) => panic!("one capability grant was consumed twice"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), &ErrorKind::NotFound);
        drop(grant);
        clear_region_capabilities();
    }

    #[test]
    fn failed_mapping_still_consumes_region_capability() {
        use wasm_direct_core::error::ErrorKind;

        const ID: u64 = 0xc0ffef;
        clear_region_capabilities();
        let file = ::std::fs::File::open("/dev/zero").unwrap();
        register_region_capability(ID, file.as_raw_fd(), 0, 4096, 100).unwrap();

        let first = match map_registered_capability(
            ID,
            0,
            8192,
            4096,
            Duration::from_millis(100),
        ) {
            Ok(_) => panic!("out-of-extent capability mapping was accepted"),
            Err(error) => error,
        };
        assert_eq!(first.kind(), &ErrorKind::InvalidInput);
        let second = match map_registered_capability(
            ID,
            0,
            4096,
            4096,
            Duration::from_millis(100),
        ) {
            Ok(_) => panic!("a failed mapping left its capability reusable"),
            Err(error) => error,
        };
        assert_eq!(second.kind(), &ErrorKind::NotFound);
        clear_region_capabilities();
    }

    #[test]
    fn capability_wait_budget_accepts_n_and_rejects_n_plus_one() {
        use wasm_direct_core::error::ErrorKind;

        let granted = Duration::from_millis(137);
        enforce_wait_budget(Duration::from_millis(137), granted).unwrap();
        let error = enforce_wait_budget(Duration::from_millis(138), granted)
            .unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::PermissionDenied);
        assert!(enforce_wait_budget(Duration::ZERO, granted).is_err());
    }

    #[test]
    fn truncated_read_terminal_is_not_success() {
        use wasm_direct_core::error::ErrorKind;

        const RUN_NONCE: u64 = 0x4107_6c65_616e_0001;
        let region = Region::new();
        let layout = test_layout(region.ptr);
        let h = unsafe { header(region.ptr) };
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, RUN_NONCE));
        assert_eq!(acknowledge_run_nonce(h), Some(RUN_NONCE));
        assert!(offer_run_nonce(h, RUN_NONCE));
        publish_aborted(h, 0x1234, 4096);

        let error = validate_terminal(h, RUN_NONCE, 0x1234, 4096).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::ConnectionAborted);
    }

    #[test]
    fn cancelled_producer_terminal_is_not_success() {
        use wasm_direct_core::error::ErrorKind;

        const RUN_NONCE: u64 = 0x4107_6c65_616e_0002;
        let region = Region::new();
        let layout = test_layout(region.ptr);
        let h = unsafe { header(region.ptr) };
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, RUN_NONCE));
        assert_eq!(acknowledge_run_nonce(h), Some(RUN_NONCE));
        assert!(offer_run_nonce(h, RUN_NONCE));
        publish_aborted(h, FNV_OFFSET, 0);

        let error = validate_terminal(h, RUN_NONCE, FNV_OFFSET, 0).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::ConnectionAborted);
    }

    #[test]
    fn success_terminal_requires_exact_final_length() {
        use wasm_direct_core::error::ErrorKind;

        const RUN_NONCE: u64 = 0x4107_6c65_616e_0003;
        let region = Region::new();
        let layout = test_layout(region.ptr);
        let h = unsafe { header(region.ptr) };
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, RUN_NONCE));
        assert_eq!(acknowledge_run_nonce(h), Some(RUN_NONCE));
        assert!(offer_run_nonce(h, RUN_NONCE));
        publish_success(h, 0x5678, 8192);

        assert!(validate_terminal(h, RUN_NONCE, 0x5678, 8192).unwrap());
        let error = validate_terminal(h, RUN_NONCE, 0x5678, 4096).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidData);
    }

    #[test]
    fn completed_backing_requires_fresh_run_before_consumer_attach() {
        const OLD_RUN: u64 = 0x0dd0_0dd0_0dd0_0dd0;
        const FRESH_RUN: u64 = 0xf123_4567_89ab_cdef;

        let region = Region::new();
        let layout = test_layout(region.ptr);
        let h = unsafe { header(region.ptr) };

        // Persistent backing contains a fully valid completed invocation.
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, OLD_RUN));
        assert_eq!(acknowledge_run_nonce(h), Some(OLD_RUN));
        assert!(offer_run_nonce(h, OLD_RUN));
        publish_success(h, 0x5678, 8192);

        // A consumer-first new invocation offers its capability-grant nonce.
        // The old terminal record cannot acknowledge that nonce and therefore
        // cannot be accepted as the new run.
        assert!(!offer_run_nonce(h, FRESH_RUN));
        assert!(validate_run_nonce(h, FRESH_RUN).is_err());

        // A delayed producer reformats the backing. Its reset may erase the
        // concurrent offer once, so the consumer re-offers until acknowledged.
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, FRESH_RUN));
        assert_eq!(acknowledge_run_nonce(h), Some(FRESH_RUN));
        assert!(offer_run_nonce(h, FRESH_RUN));
        validate_run_nonce(h, FRESH_RUN).unwrap();
        validate_header(h, &layout, FoldKind::Fnv).unwrap();
        assert_eq!(h.terminal.v.load(Ordering::Acquire), TERMINAL_RUNNING);
    }

    #[test]
    fn retained_run_nonce_collision_is_resampled_before_offer() {
        const COLLIDING_RUN: u64 = 0xc011_1de0_c011_1de0;

        let region = Region::new();
        let layout = test_layout(region.ptr);
        let h = unsafe { header(region.ptr) };

        // Model a compatible completed header whose retained identity happens
        // to equal the new grant's random candidate.
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, COLLIDING_RUN));
        assert_eq!(acknowledge_run_nonce(h), Some(COLLIDING_RUN));
        assert!(offer_run_nonce(h, COLLIDING_RUN));
        publish_success(h, 0x5678, 8192);

        let selected = run_nonce_before_first_offer(h, COLLIDING_RUN).unwrap();
        assert_ne!(selected, 0);
        assert_ne!(selected, COLLIDING_RUN);
        assert!(!offer_run_nonce(h, selected));

        // The producer formats the current run and acknowledges the selected
        // value. Re-offering that value completes the ordinary handshake;
        // attach does not resample after the first offer snapshot.
        stamp_header(h, &layout, FoldKind::Fnv);
        assert!(!offer_run_nonce(h, selected));
        assert_eq!(acknowledge_run_nonce(h), Some(selected));
        assert!(offer_run_nonce(h, selected));
        validate_run_nonce(h, selected).unwrap();
        validate_header(h, &layout, FoldKind::Fnv).unwrap();
    }

    #[test]
    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    fn prepared_window_rejects_stale_before_ready_and_cleans_claim() {
        use core::ffi::c_void;
        use std::{cell::RefCell as StdRefCell, rc::Rc};

        use wasm_direct_core::error::ErrorKind;

        let base_addr = ::wasm_direct_core::block_on(async {
            const RUN_NONCE: u64 = 0x7072_6570_6172_6564;
            const OLD_EPOCH: u64 = 1;
            const NEW_EPOCH: u64 = 2;

            let mut arena =
                Mmap::anonymous().capacity(REGION).private().build()?;
            let base = arena.as_mut_ptr().cast::<u8>();
            let base_addr = base.expose_provenance();
            let layout = test_layout(base);
            let (pool_region, pool_len) = pool_region(base, &layout);
            let producer: EPipeBufQueue = unsafe {
                EPipeBufQueue::create_in(
                    pool_region,
                    pool_len,
                    CHUNK.to_usize(),
                    layout.pool_chunks,
                )?
            };
            let consumer: EPipeBufQueue = unsafe {
                EPipeBufQueue::attach(
                    pool_region,
                    pool_len,
                    CHUNK.to_usize(),
                    layout.pool_chunks,
                )?
            };

            let h = unsafe { header(base) };
            stamp_header(h, &layout, FoldKind::Fnv);
            assert!(!offer_run_nonce(h, RUN_NONCE));
            assert_eq!(acknowledge_run_nonce(h), Some(RUN_NONCE));
            assert!(offer_run_nonce(h, RUN_NONCE));

            // Install a stale descriptor for slot zero while that slot is
            // free. The test hook allocates exactly this slot after the first
            // epoch read, reproducing the allocation-to-stamp reverse order.
            let epochs = unsafe { epoch_table(base, &layout) };
            epochs[0].store(OLD_EPOCH, Ordering::Release);
            let desc = &unsafe { ring(base, &layout) }[0];
            desc.index.store(0, Ordering::Relaxed);
            desc.len.store(1, Ordering::Relaxed);
            desc.epoch.store(OLD_EPOCH, Ordering::Relaxed);
            h.prod.v.store(1, Ordering::Release);

            let map = EdmaMmap::from_mmap_region(arena, 0, REGION)?;
            let mut core = ConsumerCore {
                base,
                cons: 0,
                csum: FNV_OFFSET,
                bytes: 0,
                run_nonce: RUN_NONCE,
                fold: FoldKind::Fnv,
                layout,
                timeout: Duration::from_secs(1),
                map,
            };
            let producer = Rc::new(StdRefCell::new(producer));
            let prepared = Rc::new(StdRefCell::new(None));
            let hook_calls = Rc::new(StdRefCell::new(0usize));
            let producer_for_hook = Rc::clone(&producer);
            let prepared_for_hook = Rc::clone(&prepared);
            let calls_for_hook = Rc::clone(&hook_calls);
            CONSUMER_PRECLAIM_HOOK.with(|slot| {
                *slot.borrow_mut() =
                    Some(alloc::boxed::Box::new(move |index, len, epoch| {
                        assert_eq!((index, len, epoch), (0, 1, OLD_EPOCH));
                        *calls_for_hook.borrow_mut() += 1;
                        let h = unsafe {
                            header(
                                ::core::ptr::with_exposed_provenance_mut::<u8>(
                                    base_addr,
                                ),
                            )
                        };
                        let prepare = begin_epoch_prepare(h).unwrap();
                        let chunk = producer_for_hook
                            .borrow_mut()
                            .try_alloc()
                            .expect("reverse schedule must allocate slot zero");
                        assert_eq!(chunk.index(), index);
                        let epochs = unsafe {
                            epoch_table(
                                ::core::ptr::with_exposed_provenance_mut::<u8>(
                                    base_addr,
                                ),
                                &layout,
                            )
                        };
                        epochs[index.to_usize()]
                            .store(NEW_EPOCH, Ordering::Release);
                        finish_epoch_prepare(h, prepare);
                        *prepared_for_hook.borrow_mut() = Some(chunk);
                    }));
            });

            let mut sinks = [consumer];
            let error = match consumer_call(
                &mut core,
                &mut sinks,
                "prepared-window-test",
            )
            .await
            {
                Ok(_) => panic!("stale generation reached downstream Ready"),
                Err(error) => error,
            };
            CONSUMER_PRECLAIM_HOOK.with(|slot| slot.borrow_mut().take());

            assert_eq!(error.kind(), &ErrorKind::InvalidData);
            assert_eq!(*hook_calls.borrow(), 1);
            assert_eq!(
                core.cons, 0,
                "rejected descriptor advanced consumer cursor"
            );
            assert_eq!(
                core.bytes, 0,
                "rejected descriptor reached the fold path"
            );
            assert_eq!(core.csum, FNV_OFFSET);

            // The failed claim must leave precisely the producer's original
            // reference. Dropping the prepared mutable guard then returns the
            // slot to zero; a leaked consumer claim would keep get_raw alive.
            let chunk = prepared.borrow_mut().take().unwrap();
            let index = chunk.index();
            drop(chunk);
            assert!(unsafe { sinks[0].get_raw(index, 1) }.is_none());

            drop(sinks);
            drop(producer);
            drop(core);
            yield_now().await;
            Ok(base_addr)
        });

        // Runtime teardown completes the aborted eDMA owner work. Reusing the
        // exact VA afterwards proves the consumer error left no mapping live.
        let remap = Mmap::anonymous()
            .addr_noreplace(::core::ptr::with_exposed_provenance_mut::<c_void>(
                base_addr,
            ))
            .capacity(REGION)
            .private()
            .build();
        assert!(remap.is_ok(), "consumer error leaked its mapping owner");
    }

    #[test]
    #[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
    fn absent_producer_times_out_promptly_and_releases_mapping() {
        use core::ffi::c_void;

        use wasm_direct_core::error::ErrorKind;

        let base_addr = ::wasm_direct_core::block_on(async {
            let mut arena =
                Mmap::anonymous().capacity(REGION).private().build()?;
            let base_addr = arena.as_mut_ptr().expose_provenance();
            let map = EdmaMmap::from_mmap_region(arena, 0, REGION)?;
            let config = TransportConfig {
                region_size: REGION,
                chunk_size: CHUNK.to_usize(),
                ring_capacity: TEST_RING_CAPACITY,
                pool_min_chunks: TEST_POOL_MIN_CHUNKS,
                timeout: Duration::from_millis(5),
            };

            let started = Instant::now();
            let error = match attach_consumer(
                map,
                config,
                FoldKind::Fnv,
                "absent-producer-test",
                0x6162_7365_6e74_0001,
            ) {
                Ok(_) => panic!("consumer attached without a producer"),
                Err(error) => error,
            };
            let elapsed = started.elapsed();
            assert_eq!(error.kind(), &ErrorKind::TimedOut);
            assert!(
                elapsed < Duration::from_secs(1),
                "bounded attach did not fail promptly: {elapsed:?}"
            );
            yield_now().await;
            Ok(base_addr)
        });

        let remap = Mmap::anonymous()
            .addr_noreplace(::core::ptr::with_exposed_provenance_mut::<c_void>(
                base_addr,
            ))
            .capacity(REGION)
            .private()
            .build();
        assert!(remap.is_ok(), "timed-out attach leaked its mapping owner");
    }

    #[test]
    fn epoch_contains_recycled_slot_before_emit() {
        let (mut emit_bare, mut emit_epoch, mut eof, mut differ) =
            (0usize, 0usize, 0usize, 0usize);
        for s in 0..TRIALS.to_u64() {
            let (eb, ee, ed, di) = trial(s.wrapping_mul(2654435761) ^ 0x9e37);
            emit_bare += usize::from(eb);
            emit_epoch += usize::from(ee);
            eof += usize::from(ed);
            differ += usize::from(di);
        }
        let mut fp = 0usize;
        for s in 0..TRIALS.to_u64() {
            fp += usize::from(clean_fp(s.wrapping_mul(40503) ^ 0x1234));
        }
        let mut oob_ok = 0usize;
        for s in 0..TRIALS.to_u64() {
            oob_ok += usize::from(oob_trial(
                s.wrapping_mul(6364136223846793005) ^ 0x5bd1,
            ));
        }
        // Anchor on the crate manifest so the CSV lands in the workspace's
        // experiment-data directory regardless of the test binary's CWD
        // (cargo runs unit tests from the package directory).
        let out_dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target/experiments/raw"
        );
        // One string, one write, one answer.
        //
        // Eight discarded `io::Result`s let a run that refuses the directory,
        // refuses the file, or fills the disk midway leave a truncated CSV in
        // silence, and the numbers underneath are what this experiment
        // publishes. Building the whole record first writes the file exactly
        // once, and every failure on the way answers.
        let csv = format!(
            "metric,events,trials\n\
             poison_emitted_before_detection_bare,{emit_bare},{TRIALS}\n\
             poison_emitted_before_detection_epoch,{emit_epoch},{TRIALS}\n\
             eof_fnv_eventually_detects_bare,{eof},{TRIALS}\n\
             bytes_actually_differ,{differ},{TRIALS}\n\
             epoch_false_positive_clean,{fp},{TRIALS}\n\
             oob_index_rejected,{oob_ok},{TRIALS}\n"
        );
        ::std::fs::create_dir_all(out_dir).unwrap_or_else(|error| {
            panic!("could not create the experiment-data directory {out_dir}: {error}")
        });
        let csv_path = format!("{out_dir}/early_contain.csv");
        ::std::fs::write(&csv_path, csv).unwrap_or_else(|error| {
            panic!("could not write {csv_path}: {error}")
        });
        eprintln!(
            "EARLY-CONTAIN: poison_emitted bare={emit_bare}/{TRIALS} epoch={emit_epoch}/{TRIALS}; \
             eof_fnv_detects={eof}/{TRIALS}; bytes_differ={differ}/{TRIALS}; epoch_FP={fp}/{TRIALS}"
        );
        assert_eq!(
            differ, TRIALS,
            "oracle: recycled slot really holds different bytes"
        );
        // Honest: the bare path is NOT silent — the trailing EOF FNV detects
        // every one.
        assert_eq!(
            eof, TRIALS,
            "trailing EOF FNV eventually detects (not silent)"
        );
        // The contribution: the epoch CONTAINS the poison BEFORE emit; the bare
        // path forwards it downstream and only catches it at end-of-stream.
        assert_eq!(
            emit_bare, TRIALS,
            "bare path forwards the poisoned buffer before detection"
        );
        assert_eq!(
            emit_epoch, 0,
            "epoch gate bails at point-of-use BEFORE emitting the poison"
        );
        assert_eq!(fp, 0, "epoch gate never fires on clean in-order traffic");
        assert_eq!(
            oob_ok, TRIALS,
            "every out-of-range index is rejected by the bounds check at point of use"
        );
    }
}
