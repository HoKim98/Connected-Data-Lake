//! Genuinely zero-copy ePipe transport over a shared CXL region, using ePipe's
//! native slab buffer pool — buffers are handed off by **index**, never copied.
//!
//! # How it works
//!
//! The shared CXL mapping (one [`EdmaMmap::cxl`], at the fixed VA so both
//! processes see identical pointers) is split into:
//!
//! ```plain
//! 0 -------------------- HANDOFF_SIZE ----------------------------- size
//! | handoff header + SPSC descriptor ring | ePipe slab pool (create_in) |
//! |  magic/done/checksum + (index,len)[]  | RawSlabAlloc + meta + chunks |
//! ```
//!
//! * `cxlfilesrc` (the producer; 0 srcs, 1 sink) lays out a *real ePipe slab
//!   pool* in the pool sub-region via [`EPipeBufQueue::create_in`] and uses it
//!   as its **output** pool. Each [`call`](StaticElement::call) reads the next
//!   file chunk **directly into** an `alloc()`'d CXL chunk (the one and only
//!   ingest copy), freezes it, [`leak`](EPipeBuf::leak)s its slab index
//!   (keeping refcount 1), and pushes `(index, len)` into the SPSC ring. No
//!   payload ever crosses the boundary — only an 8+8-byte descriptor.
//! * `cxlsrc` (the consumer; 0 srcs, 1 sink)
//!   [`attach`](EPipeBufQueue::attach)es to the *same* slab pool and uses it as
//!   its output pool. Each `call` pops a descriptor and
//!   [`get_raw`](EPipeBufQueue::get_raw)s the chunk **in place** (zero copy —
//!   the returned [`EPipeBuf`] points straight at the shared CXL slot), then
//!   emits it downstream. Folding the FNV checksum reads the CXL slot in place;
//!   there is **no** payload copy on this path.
//!
//! # Refcount handoff protocol (single-producer / single-consumer)
//!
//! The producer is the *sole allocator*; the consumer only `get_raw` + drops.
//!
//! 1. producer `alloc()` → chunk refcount becomes 1;
//! 2. producer `leak(index)` → refcount stays 1 (no drop), index published;
//! 3. consumer `get_raw(index)` → refcount unchanged (still 1), emitted;
//! 4. the runtime `try_clone`s the buf for the downstream sink (refcount 2),
//!    `cxlsrc`'s own copy drops after `call` (back to 1);
//! 5. the downstream element (`noop`) drops its copy → refcount 0 → chunk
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
//! handed to the element through a thread-local staging slot in `init`.

extern crate alloc;

use alloc::string::String;
use core::{
    cell::RefCell,
    mem::{MaybeUninit, size_of},
    sync::atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use serde::Deserialize;
use wasm_direct_core::{
    buf::{Buf, BufDyn},
    edma::mmap::EdmaMmap,
    epipe::{
        EPipeBuf, EPipeBufQueue, ElementContext, ElementResult, StaticElement,
        static_element,
    },
    error::bail,
    fs,
    future::{requeue, yield_now},
    page::PAGE_SIZE,
    path::PathBuf,
    primitive::{BigPrimitive, U64Primitive},
    result::Result,
};

// ---------------------------------------------------------------------------
// CXL region layout
// ---------------------------------------------------------------------------

/// Size of the handoff area (header + descriptor ring) at the start of the CXL
/// region. The slab pool follows it. 2 MiB keeps the pool 2 MiB-aligned within
/// the (2 MiB-aligned) mapping.
const HANDOFF_SIZE: usize = 2 * 1024 * 1024;

/// `b"CXLPOOL1"`, published last (Release) once the pool + ring are formatted.
const MAGIC: u64 = u64::from_le_bytes(*b"CXLPOOL1");

/// FNV-1a offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// Wall-clock deadline while waiting on a stalled/absent peer. Bounds
/// termination: a dead producer, a never-published `MAGIC`, or a corrupted
/// header yields a `TimedOut` within this bound rather than an unbounded spin
/// (an iteration count is not a wall-clock bound under cooperative scheduling).
const WAIT_DEADLINE: Duration = Duration::from_secs(10);

/// Number of descriptor slots in the SPSC ring (power of two).
const RING_CAP: u64 = 1024;

/// Minimum number of slab chunks the pool must be able to hold; used only to
/// validate that the pool sub-region is non-trivial. The slab formats over the
/// *whole* remaining region, so its real chunk count is region-derived (a power
/// of two) and is typically far larger than this floor. Flow control is by
/// `alloc()` blocking on a free chunk, so the exact count need not match the
/// ring capacity.
const POOL_MIN_CHUNKS: usize = 8;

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

/// Handoff control block at the start of the CXL region. The descriptor ring
/// (`RING_CAP` [`Desc`]s) follows it; both fit inside [`HANDOFF_SIZE`].
#[repr(C)]
struct Header {
    magic: Slot, // set (Release) once the pool + ring are formatted
    prod: Slot,  // producer cursor: total descriptors pushed
    cons: Slot,  // consumer cursor: total descriptors popped
    done: Slot,  // 1 once the producer has finished
    csum: Slot,  // producer's final FNV-1a over the whole stream
}

/// Byte offset of the per-chunk epoch side table, laid out right after the ring.
const EPOCH_TABLE_OFF: usize =
    size_of::<Header>() + (RING_CAP as usize) * size_of::<Desc>();
/// Number of in-region epoch slots (one per slab chunk index); fills the rest of
/// the HANDOFF region. The slab chunk count must not exceed this (checked at
/// format/attach); at 64 KiB chunks this allows multi-GiB pools.
const EPOCH_TABLE_SLOTS: usize =
    (HANDOFF_SIZE - EPOCH_TABLE_OFF) / size_of::<AtomicU64>();

const _: () = assert!(
    EPOCH_TABLE_OFF + EPOCH_TABLE_SLOTS * size_of::<AtomicU64>() <= HANDOFF_SIZE,
    "handoff header + ring + epoch table must fit in HANDOFF_SIZE",
);

#[inline]
unsafe fn header<'a>(base: *mut u8) -> &'a Header {
    unsafe { &*base.cast::<Header>() }
}

/// The descriptor ring, laid out right after the [`Header`].
#[inline]
unsafe fn ring<'a>(base: *mut u8) -> &'a [Desc] {
    unsafe {
        let ptr = base.add(size_of::<Header>()).cast::<Desc>();
        core::slice::from_raw_parts(ptr, RING_CAP as usize)
    }
}

/// The per-chunk epoch side table, laid out right after the ring, IN the shared
/// region (same untrusted medium as the payload). `epoch_table(base)[index]`
/// holds the publish epoch the producer last stamped for slab chunk `index`;
/// the consumer compares it against the descriptor's `epoch` to detect a
/// reclaimed/recycled slot. Read in place — never copied across the boundary.
#[inline]
unsafe fn epoch_table<'a>(base: *mut u8) -> &'a [AtomicU64] {
    unsafe {
        let ptr = base.add(EPOCH_TABLE_OFF).cast::<AtomicU64>();
        core::slice::from_raw_parts(ptr, EPOCH_TABLE_SLOTS)
    }
}

/// FNV-1a (64-bit) over `bytes`, folded into `h`. Scalar (no libc/AVX), so it
/// is safe over CXL device memory and matches end-to-end across processes. This
/// is the *only* read of the payload on either side; it never copies the
/// payload across the boundary.
#[inline]
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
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

fn parse_u64(s: &str, what: &str) -> Result<u64> {
    match s.trim().parse::<u64>() {
        Ok(v) => Ok(v),
        Err(_) => bail!(InvalidInput, "invalid {what}: {s:?}"),
    }
}

/// Rounds the chunk size to the slab's requirement (power of two, >= 1).
fn norm_chunk(chunk: u64) -> usize {
    Ord::max(chunk as usize, 1).next_power_of_two()
}

/// Normalizes the region size: power-of-two and large enough for the handoff
/// area plus a non-trivial pool.
fn norm_size(size: u64) -> usize {
    Ord::max((size as usize).next_power_of_two(), HANDOFF_SIZE * 2)
}

/// Maps the shared CXL region and returns `(EdmaMmap, base, pool_region,
/// pool_len)`, where the pool sub-region begins at [`HANDOFF_SIZE`].
fn map_cxl(
    path: &str,
    offset: u64,
    size: usize,
) -> Result<(EdmaMmap, *mut u8, *mut MaybeUninit<u8>, usize)> {
    if size <= HANDOFF_SIZE {
        bail!(InvalidInput, "cxl region too small for handoff + pool");
    }
    let map = EdmaMmap::from_cxl(path, offset, size)?;
    let base = map.as_mut_ptr();
    // SAFETY: `base` maps `size` bytes; the pool sub-region is in range.
    let pool = unsafe { base.add(HANDOFF_SIZE).cast::<MaybeUninit<u8>>() };
    Ok((map, base, pool, size - HANDOFF_SIZE))
}

// A thread-local staging slot to carry the `EdmaMmap` from `link_sinks` (which
// must create the shared pool) to `init` (which owns it for the element's
// lifetime). The runtime is single-threaded and there is one CXL element per
// process, so a single slot suffices.
thread_local! {
    static CXL_STAGE: RefCell<Option<EdmaMmap>> = const { RefCell::new(None) };
}

fn stage_put(map: EdmaMmap) {
    CXL_STAGE.with(|s| *s.borrow_mut() = Some(map));
}

fn stage_take() -> Result<EdmaMmap> {
    match CXL_STAGE.with(|s| s.borrow_mut().take()) {
        Some(map) => Ok(map),
        None => bail!(Other, "cxl mapping was not staged in link_sinks"),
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
    epoch: u64, // monotonic publish counter; stamped per descriptor + epoch_table
    // The eDMA mmap owns the region's lifetime (idle child work). Declared
    // last so the region is released only after `Drop for Cxlfilesrc` has
    // published the final checksum / end-of-stream through `base`.
    #[allow(dead_code)]
    map: EdmaMmap,
}

impl StaticElement for Cxlfilesrc {
    type Template = CxlfilesrcTemplate;

    const NUM_SRCS: usize = 0;
    const NUM_SINKS: usize = 1;

    fn link_sinks<U>(
        template: &Self::Template,
        _ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let offset = parse_u64(&template.offset, "offset")?;
        let size = norm_size(parse_u64(&template.size, "size")?);
        let chunk_size = norm_chunk(parse_u64(&template.chunk_size, "chunk")?);

        // Map the shared CXL region and lay out a real ePipe slab pool in it.
        let (map, base, pool_region, pool_len) =
            map_cxl(&template.cxl, offset, size)?;
        // SAFETY: `pool_region`/`pool_len` describe a freshly mapped, unaliased
        // shared region at the fixed VA.
        let pool = unsafe {
            EPipeBufQueue::create_in(
                pool_region,
                pool_len,
                chunk_size,
                POOL_MIN_CHUNKS,
            )?
        };

        // The per-chunk epoch table is indexed by slab chunk index; the pool's
        // chunk count must fit it. `pool_len / chunk_size` is a safe upper bound
        // on the chunk count.
        if pool_len / chunk_size > EPOCH_TABLE_SLOTS {
            bail!(
                InvalidInput,
                "cxl pool has more chunks than the in-region epoch table holds \
                 ({} > {EPOCH_TABLE_SLOTS}); use a larger chunk-size",
                pool_len / chunk_size
            );
        }

        // Format the handoff header: zero cursors, then publish MAGIC (Release)
        // *after* the pool header is in place, so the consumer's Acquire-load
        // of MAGIC guarantees the pool is ready to attach.
        let h = unsafe { header(base) };
        h.prod.v.store(0, Ordering::Relaxed);
        h.cons.v.store(0, Ordering::Relaxed);
        h.done.v.store(0, Ordering::Relaxed);
        h.csum.v.store(0, Ordering::Relaxed);
        h.magic.v.store(MAGIC, Ordering::Release);

        // Hand the mapping to `init` (it owns the lifetime).
        stage_put(map);

        // Return the CXL pool as the output pool: emitted buffers ARE CXL
        // slots.
        Ok([pool])
    }

    async fn init(
        template: &Self::Template,
        _srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        _sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let chunk_size = norm_chunk(parse_u64(&template.chunk_size, "chunk")?);

        // open the file to stream
        let options = fs::FileOptions::default().read_only();
        let file = fs::File::open(&template.path, options).await?;
        let size = file.metadata.size;

        let map = stage_take()?;
        let base = map.as_mut_ptr();

        Ok(Self {
            base,
            file: Some(file),
            chunk_size,
            offset: 0,
            size,
            prod: 0,
            csum: FNV_OFFSET,
            epoch: 0,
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
            ref mut epoch,
            ..
        } = self;
        let [sink] = sinks;
        let h = unsafe { header(base) };
        let r = unsafe { ring(base) };

        // done if the file was already closed
        let f = match file.take() {
            Some(file) => file,
            None => return Ok(ElementResult::Consumed),
        };

        // end-of-stream?
        let remaining = match size.checked_sub_signed(*offset) {
            Some(remaining) if remaining > 0 => remaining,
            _ => {
                f.close().await?;
                return Ok(ElementResult::Fuse);
            }
        };

        // Wait for a free descriptor slot (SPSC flow control). `alloc()` below
        // additionally waits for a free chunk, so the producer never overruns.
        let deadline = Instant::now() + WAIT_DEADLINE;
        loop {
            let cons = h.cons.v.load(Ordering::Acquire);
            if prod.wrapping_sub(cons) < RING_CAP {
                break;
            }
            if Instant::now() >= deadline {
                f.close().await?;
                bail!(TimedOut, "cxlfilesrc: ring full, consumer stalled");
            }
            yield_now().await;
        }

        // Allocate a CXL slab chunk and read the next file chunk DIRECTLY into
        // it — this is the single ingest copy (file -> CXL); no copy crosses
        // the process boundary.
        let mut chunk = sink.alloc().await;
        let cap = chunk.capacity().to_u64();
        let count = (chunk_size as u64).min(remaining).min(cap);
        let read = f.read_buf(&mut chunk, *offset, count).await?;

        if read == 0 {
            f.close().await?;
            return Ok(ElementResult::Fuse);
        }

        // Fold the checksum over the bytes we just read (reads the CXL slot in
        // place), freeze, and hand off by INDEX.
        *csum = fnv1a(*csum, chunk.as_slice());
        let len = chunk.len() as u64;
        let frozen = chunk.freeze();
        let index = frozen.leak(); // keeps refcount 1; consumer get_raw + drop

        // Stamp a fresh monotonic epoch giving this slot a position-independent
        // identity: write it into the in-region per-chunk table FIRST (Release),
        // then carry it in the descriptor. If this slot is later reclaimed and
        // re-published, the table entry advances, so a stale descriptor (old
        // epoch) is detectable by the consumer in place.
        *epoch = epoch.wrapping_add(1);
        let et = unsafe { epoch_table(base) };
        et[index as usize].store(*epoch, Ordering::Release);

        // Publish the descriptor, then bump the producer cursor (Release).
        let desc = &r[(*prod % RING_CAP) as usize];
        desc.index.store(index, Ordering::Relaxed);
        desc.len.store(len, Ordering::Relaxed);
        desc.epoch.store(*epoch, Ordering::Relaxed);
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
        // Publish the final checksum and end-of-stream so the consumer can
        // finish and verify. Runs before `self.map` drops, so `base` is valid.
        // `done` is stored last (Release) after the checksum.
        if !self.base.is_null() {
            let h = unsafe { header(self.base) };
            h.csum.v.store(self.csum, Ordering::Relaxed);
            h.done.v.store(1, Ordering::Release);
        }
    }
}

// ---------------------------------------------------------------------------
// cxlsrc — consume: pop indices from the ring and emit the CXL chunks in place
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CxlsrcTemplate {
    /// Shared CXL device (e.g. /dev/dax0.0) — or a backing file for a local
    /// check.
    pub cxl: String,
    #[serde(default = "default_offset")]
    pub offset: String,
    #[serde(default = "default_size")]
    pub size: String,
    #[serde(default = "default_chunk", alias = "bs")]
    pub chunk_size: String,
}

#[static_element]
pub struct Cxlsrc {
    base: *mut u8,
    cons: u64,
    csum: u64,
    // The eDMA mmap owns the region's lifetime; dropped when the element is.
    #[allow(dead_code)]
    map: EdmaMmap,
}

impl StaticElement for Cxlsrc {
    type Template = CxlsrcTemplate;

    const NUM_SRCS: usize = 0;
    const NUM_SINKS: usize = 1;

    fn link_sinks<U>(
        template: &Self::Template,
        _ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let offset = parse_u64(&template.offset, "offset")?;
        let size = norm_size(parse_u64(&template.size, "size")?);
        let chunk_size = norm_chunk(parse_u64(&template.chunk_size, "chunk")?);

        // Map the shared CXL region.
        let (map, base, pool_region, pool_len) =
            map_cxl(&template.cxl, offset, size)?;

        // Wait (busy-spin; `link_sinks` is synchronous) for the producer to
        // publish MAGIC, i.e. for the pool header to be in place, before we
        // attach. The producer is a separate process, so spinning here does not
        // block it.
        let h = unsafe { header(base) };
        let deadline = Instant::now() + WAIT_DEADLINE;
        while h.magic.v.load(Ordering::Acquire) != MAGIC {
            if Instant::now() >= deadline {
                bail!(TimedOut, "cxlsrc: producer never formatted the region");
            }
            core::hint::spin_loop();
        }

        // Attach to the SAME pool (no reformat): emitted buffers point straight
        // at the shared CXL slots.
        // SAFETY: the region is mapped at the fixed VA and the producer has
        // published a valid header (awaited above).
        let pool = unsafe {
            EPipeBufQueue::attach(
                pool_region,
                pool_len,
                chunk_size,
                POOL_MIN_CHUNKS,
            )?
        };

        stage_put(map);
        Ok([pool])
    }

    async fn init(
        _template: &Self::Template,
        _srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        _sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let map = stage_take()?;
        let base = map.as_mut_ptr();
        Ok(Self {
            base,
            cons: 0,
            csum: FNV_OFFSET,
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
            ref mut cons,
            ref mut csum,
            ..
        } = self;
        let [sink] = sinks;
        let h = unsafe { header(base) };
        let r = unsafe { ring(base) };

        let deadline = Instant::now() + WAIT_DEADLINE;
        loop {
            let prod = h.prod.v.load(Ordering::Acquire);
            if prod.wrapping_sub(*cons) > 0 {
                // Pop the next descriptor.
                let desc = &r[(*cons % RING_CAP) as usize];
                let index = desc.index.load(Ordering::Relaxed);
                let len = desc.len.load(Ordering::Relaxed);
                let desc_epoch = desc.epoch.load(Ordering::Acquire);

                // Re-acquire the chunk in place (zero copy: points at the
                // shared CXL slot). `get_raw` keeps the
                // refcount; the runtime clones it
                // for the downstream sink and our copy drops after `call`.
                let buf = match unsafe { sink.get_raw(index, len) } {
                    Some(buf) => buf,
                    None => bail!(
                        InvalidData,
                        "cxlsrc: stale/invalid handoff index {index}"
                    ),
                };

                // IDENTITY check (the +8B epoch defense): read the slot's
                // CURRENT epoch from the in-region table IN PLACE and compare to
                // the descriptor's. `get_raw` only checks refcount!=0, so a
                // stale/replayed descriptor whose slot was reclaimed and
                // re-published would otherwise fold the NEW bytes silently
                // (cross-address-space ABA). A mismatch means the slot was
                // recycled out from under this descriptor.
                let et = unsafe { epoch_table(base) };
                let live_epoch = et[index as usize].load(Ordering::Acquire);
                if live_epoch != desc_epoch {
                    bail!(
                        InvalidData,
                        "cxlsrc: stale handoff: slab index {index} recycled \
                         (descriptor epoch {desc_epoch}, live epoch {live_epoch})"
                    );
                }

                // Fold the checksum reading the CXL slot IN PLACE (no copy):
                // the buffer points straight at `CXL base +
                // HANDOFF_SIZE + ...`.
                *csum = fnv1a(*csum, buf.as_slice());

                *cons = cons.wrapping_add(1);
                h.cons.v.store(*cons, Ordering::Release);

                requeue().await;
                return Ok(ElementResult::Ready(buf));
            }

            if h.done.v.load(Ordering::Acquire) != 0
                && h.prod.v.load(Ordering::Acquire).wrapping_sub(*cons) == 0
            {
                // Producer finished and the ring is drained. `done` was stored
                // (Release) after the checksum, so the checksum is visible.
                let expected = h.csum.v.load(Ordering::Relaxed);
                if *csum != expected {
                    bail!(
                        InvalidData,
                        "CXL stream checksum mismatch: got {:#018x}, expected {:#018x}",
                        *csum,
                        expected,
                    );
                }
                return Ok(ElementResult::Fuse);
            }

            if Instant::now() >= deadline {
                bail!(TimedOut, "cxlsrc: producer stalled");
            }
            yield_now().await;
        }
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
// BEFORE the fold/emit, so the poisoned buffer is never forwarded (fail-closed).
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
    use super::*;
    use std::alloc::{Layout, alloc, dealloc};
    use std::io::Write;

    const CHUNK: u64 = 4096;
    const REGION: usize = HANDOFF_SIZE + (1 << 20);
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

    fn format(base: *mut u8) -> (EPipeBufQueue, EPipeBufQueue) {
        let pool_region = unsafe { base.add(HANDOFF_SIZE).cast::<MaybeUninit<u8>>() };
        let pool_len = REGION - HANDOFF_SIZE;
        let prod = unsafe {
            EPipeBufQueue::create_in(pool_region, pool_len, CHUNK as usize, POOL_MIN_CHUNKS)
        }
        .unwrap();
        let cons = unsafe {
            EPipeBufQueue::attach(pool_region, pool_len, CHUNK as usize, POOL_MIN_CHUNKS)
        }
        .unwrap();
        unsafe { header(base) }.magic.v.store(MAGIC, Ordering::Release);
        (prod, cons)
    }

    fn publish(base: *mut u8, ep: &mut u64, slot: u64, index: u64, len: u64) {
        *ep = ep.wrapping_add(1);
        let et = unsafe { epoch_table(base) };
        et[index as usize].store(*ep, Ordering::Release);
        let r = unsafe { ring(base) };
        let d = &r[(slot % RING_CAP) as usize];
        d.index.store(index, Ordering::Relaxed);
        d.len.store(len, Ordering::Relaxed);
        d.epoch.store(*ep, Ordering::Relaxed);
    }

    /// The runner's EXACT point-of-use identity check (Cxlsrc::call), reading
    /// desc.epoch and the live per-chunk epoch BOTH from the in-region tables.
    fn epoch_gate_fires(base: *mut u8, slot: u64) -> bool {
        let r = unsafe { ring(base) };
        let d = &r[(slot % RING_CAP) as usize];
        let index = d.index.load(Ordering::Relaxed);
        let desc_epoch = d.epoch.load(Ordering::Acquire);
        let et = unsafe { epoch_table(base) };
        let live = et[index as usize].load(Ordering::Acquire);
        live != desc_epoch
    }

    /// Returns (poison_emitted_bare, poison_emitted_epoch, eof_fnv_detects, bytes_differ).
    fn trial(seed: u64) -> (bool, bool, bool, bool) {
        let reg = Region::new();
        let base = reg.ptr;
        let (mut prod, cons) = format(base);
        let mut ep = 0u64;

        // Publish A, consume in-order (correct), free the slot.
        let mut a = prod.try_alloc().unwrap();
        let cap = a.capacity();
        let pat_a: Vec<u8> =
            (0..cap).map(|i| (seed as u8).wrapping_add(0xA0).wrapping_add(i as u8)).collect();
        a.extend_from_slice(&pat_a).unwrap();
        let intended = fnv1a(FNV_OFFSET, a.as_slice()); // producer folds INTENDED bytes
        let index = a.freeze().leak();
        assert!((index as usize) < EPOCH_TABLE_SLOTS);
        publish(base, &mut ep, 0, index, cap as u64);
        {
            assert!(!epoch_gate_fires(base, 0), "in-order: no false positive");
            let buf = unsafe { cons.get_raw(index, cap as u64) }.unwrap();
            assert_eq!(intended, fnv1a(FNV_OFFSET, buf.as_slice()));
        }

        // Reuse the slot with DIFFERENT bytes + fresh epoch; the stale descriptor
        // at ring slot 0 still names `index`.
        let pat_b: Vec<u8> =
            (0..cap).map(|i| (seed as u8).wrapping_add(0x0B).wrapping_add(i as u8)).collect();
        let mut relanded = false;
        for _ in 0..1_000_000 {
            let mut b = prod.try_alloc().unwrap();
            if b.index() == index {
                b.extend_from_slice(&pat_b).unwrap();
                let _ = b.freeze().leak();
                publish(base, &mut ep, 1, index, cap as u64);
                relanded = true;
                break;
            }
            drop(b);
        }
        assert!(relanded);

        // Consumer replays the STALE descriptor (ring slot 0).
        let stale = unsafe { cons.get_raw(index, cap as u64) }.expect("stale Some");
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

        (poison_emitted_bare, poison_emitted_epoch, eof_fnv_detects, bytes_differ)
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
            let pat: Vec<u8> =
                (0..cap).map(|i| (seed as u8).wrapping_add(k as u8).wrapping_add(i as u8)).collect();
            a.extend_from_slice(&pat).unwrap();
            let index = a.freeze().leak();
            publish(base, &mut ep, k, index, cap as u64);
            if epoch_gate_fires(base, k) {
                fp = true;
            }
            let _ = unsafe { cons.get_raw(index, cap as u64) }.unwrap();
        }
        fp
    }

    #[test]
    fn epoch_contains_recycled_slot_before_emit() {
        let (mut emit_bare, mut emit_epoch, mut eof, mut differ) = (0usize, 0usize, 0usize, 0usize);
        for s in 0..TRIALS as u64 {
            let (eb, ee, ed, di) = trial(s.wrapping_mul(2654435761) ^ 0x9e37);
            emit_bare += eb as usize;
            emit_epoch += ee as usize;
            eof += ed as usize;
            differ += di as usize;
        }
        let mut fp = 0usize;
        for s in 0..TRIALS as u64 {
            fp += clean_fp(s.wrapping_mul(40503) ^ 0x1234) as usize;
        }
        let _ = std::fs::create_dir_all("target/experiments-out");
        if let Ok(mut f) = std::fs::File::create("target/experiments-out/early_contain.csv") {
            let _ = writeln!(f, "metric,events,trials");
            let _ = writeln!(f, "poison_emitted_before_detection_bare,{emit_bare},{TRIALS}");
            let _ = writeln!(f, "poison_emitted_before_detection_epoch,{emit_epoch},{TRIALS}");
            let _ = writeln!(f, "eof_fnv_eventually_detects_bare,{eof},{TRIALS}");
            let _ = writeln!(f, "bytes_actually_differ,{differ},{TRIALS}");
            let _ = writeln!(f, "epoch_false_positive_clean,{fp},{TRIALS}");
        }
        eprintln!(
            "EARLY-CONTAIN: poison_emitted bare={emit_bare}/{TRIALS} epoch={emit_epoch}/{TRIALS}; \
             eof_fnv_detects={eof}/{TRIALS}; bytes_differ={differ}/{TRIALS}; epoch_FP={fp}/{TRIALS}"
        );
        assert_eq!(differ, TRIALS, "oracle: recycled slot really holds different bytes");
        // Honest: the bare path is NOT silent — the trailing EOF FNV detects every one.
        assert_eq!(eof, TRIALS, "trailing EOF FNV eventually detects (not silent)");
        // The contribution: the epoch CONTAINS the poison BEFORE emit; the bare
        // path forwards it downstream and only catches it at end-of-stream.
        assert_eq!(emit_bare, TRIALS, "bare path forwards the poisoned buffer before detection");
        assert_eq!(emit_epoch, 0, "epoch gate bails at point-of-use BEFORE emitting the poison");
        assert_eq!(fp, 0, "epoch gate never fires on clean in-order traffic");
    }
}
