//! `demo-cxl-guest` — a wasm-direct **guest** that shares CXL memory zero-copy.
//!
//! This crate is a guest sandbox module (like [`hello-world`]): `#![no_std]`,
//! built as a native `.so` or to `wasm32`, exposing a single `#[export] async`
//! entry point. It is loaded and driven by `demo-cxl-guest-runner` (the host).
//!
//! The demo realizes the task end-to-end:
//!
//! 1. A guest **dynamically declares a region as shared memory** — role `init`
//!    formats the shared region's layout (header + two SPSC rings) at runtime.
//! 2. The **other guest dynamically attaches a same-size shared region** —
//!    roles `ping`/`echo` recompute the identical layout from the region size.
//! 3. Both guests operate on the **same physical CXL pages**: the host runner
//!    maps the CXL dax device (`MAP_SHARED`) and hands each guest the base
//!    pointer of that mapping. Two guests in two VMs therefore read/write the
//!    very same CXL bytes **in place** — zero-copy across guests. Every payload
//!    is checksum-verified on both ends to prove the bytes cross intact with no
//!    copy/serialization.
//!
//! The guest itself is `no_std` and cannot map devices (that is the runtime's
//! job); it receives the already-mapped shared region as a raw pointer and runs
//! the lock-free producer/consumer protocol over it.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;
use core::{
    mem::size_of,
    ptr, slice, str,
    sync::atomic::{AtomicU64, Ordering, fence},
};

use wasm_direct_core::{
    epipe::EPipeCommand, error::bail, export, result::Result,
};

// ---------------------------------------------------------------------------
// Roles (selected by the host runner)
// ---------------------------------------------------------------------------

const ROLE_INIT: u64 = 0;
const ROLE_PING: u64 = 1;
const ROLE_ECHO: u64 = 2;

// ---------------------------------------------------------------------------
// On-medium layout (lives inside the shared CXL region)
// ---------------------------------------------------------------------------

/// Magic stamped at the start of a formatted region (`b"CXLGSTv1"`).
const MAGIC: u64 = u64::from_le_bytes(*b"CXLGSTv1");

/// Bytes reserved for the [`Header`] before the rings begin.
const HEADER_BYTES: usize = 128;
/// Ring-region alignment / [`RingHeader`] cache-line padding.
const RING_ALIGN: usize = 128;

/// `flags` bit asking the responder to stop.
const FLAG_SHUTDOWN: u32 = 1 << 0;

/// Floor slot size; the real slot size is derived from the requested payload at
/// `init`, so there is no compiled-in payload cap.
const DEFAULT_SLOT_BYTES: u32 = 4096;
/// Cap on ring depth; the actual depth is the largest power of two whose two
/// rings fit the shared window for the chosen slot size.
const DEFAULT_RING_SLOTS: u32 = 256;

/// Deadlock backstop: bail out after this many spins on a stalled ring.
const SPIN_CAP: u64 = 50_000_000_000;

/// Control block written once by `init`, read by both endpoints.
#[derive(Copy, Clone)]
#[repr(C)]
struct Header {
    magic: u64,
    region_size: u64,
    slot_bytes: u32,
    ring_slots: u32,
    req_off: u64,
    resp_off: u64,
}

/// Per-ring producer/consumer cursors, each on its own cache line.
#[repr(C, align(128))]
struct RingHeader {
    head: AtomicU64,
    _pad0: [u8; RING_ALIGN - 8],
    tail: AtomicU64,
    _pad1: [u8; RING_ALIGN - 8],
}

/// Per-slot header, followed by `slot_bytes - SLOT_HDR` payload bytes.
#[derive(Copy, Clone)]
#[repr(C)]
struct SlotHeader {
    seq: u64,
    checksum: u32,
    len: u32,
    flags: u32,
    _pad: u32,
}

const RING_HDR: usize = size_of::<RingHeader>();
const SLOT_HDR: usize = size_of::<SlotHeader>();

struct LayoutPlan {
    req_off: u64,
    resp_off: u64,
    total: usize,
}

#[inline]
const fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

#[inline]
fn ring_region_bytes(slot_bytes: u32, ring_slots: u32) -> usize {
    align_up(
        RING_HDR + ring_slots as usize * slot_bytes as usize,
        RING_ALIGN,
    )
}

#[inline]
fn plan_layout(slot_bytes: u32, ring_slots: u32) -> LayoutPlan {
    let ring = ring_region_bytes(slot_bytes, ring_slots);
    let req_off = HEADER_BYTES as u64;
    let resp_off = req_off + ring as u64;
    let total = resp_off as usize + ring;
    LayoutPlan {
        req_off,
        resp_off,
        total,
    }
}

/// Derives the on-medium geometry for a window of `size` bytes that must carry
/// a largest round-trip `payload`. Slots are sized to fit the payload (with a
/// small floor); the ring depth is the largest power of two (at least two,
/// capped at [`DEFAULT_RING_SLOTS`]) whose two rings plus the header fit the
/// window. The ONLY bound on the payload is therefore the physical window size,
/// reported explicitly here, never a compiled-in constant.
fn plan_geometry(size: usize, payload: usize) -> Result<(u32, u32)> {
    let slot_bytes = align_up(payload + SLOT_HDR, RING_ALIGN)
        .max(DEFAULT_SLOT_BYTES as usize);
    if slot_bytes > u32::MAX as usize {
        bail!(
            InvalidInput,
            "payload {payload} too large for a 32-bit slot"
        );
    }
    let slot_bytes = slot_bytes as u32;
    let mut ring_slots = DEFAULT_RING_SLOTS;
    while ring_slots >= 2 {
        if plan_layout(slot_bytes, ring_slots).total <= size {
            return Ok((slot_bytes, ring_slots));
        }
        ring_slots /= 2;
    }
    bail!(
        InvalidInput,
        "shared window ({size} B) too small for payload {payload} B: it must \
         hold two rings of at least two {slot_bytes} B slots; increase --size"
    )
}

// ---------------------------------------------------------------------------
// Lock-free SPSC ring over the shared CXL region
// ---------------------------------------------------------------------------

#[inline]
unsafe fn ring_header<'a>(base: *mut u8, off: u64) -> &'a RingHeader {
    unsafe { &*base.add(off as usize).cast::<RingHeader>() }
}

#[inline]
unsafe fn slot_at(
    base: *mut u8,
    off: u64,
    slot_bytes: u32,
    ring_slots: u32,
    cursor: u64,
) -> *mut u8 {
    let idx = (cursor % ring_slots as u64) as usize;
    unsafe { base.add(off as usize + RING_HDR + idx * slot_bytes as usize) }
}

/// Byte-wise volatile copy. Used instead of `ptr::copy_nonoverlapping` (which
/// lowers to libc `memcpy`) because (a) the destination is device-mapped CXL
/// memory, where volatile access is the correct semantics, and (b) glibc's
/// vectorized `memcpy` may pick a CPU path that faults under some emulated
/// CPUs.
///
/// # Safety
/// `dst`/`src` must be valid for `len` bytes.
#[inline]
unsafe fn copy_volatile(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0;
    while i < len {
        unsafe { dst.add(i).write_volatile(src.add(i).read_volatile()) };
        i += 1;
    }
}

/// FNV-1a (32-bit), read straight from the shared CXL pages.
#[inline]
fn checksum(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Produces one message (sole producer of `off`'s ring).
///
/// # Safety
/// `base`/`off` must denote a valid mapped ring; caller is the sole producer.
unsafe fn ring_produce(
    base: *mut u8,
    off: u64,
    slot_bytes: u32,
    ring_slots: u32,
    seq: u64,
    flags: u32,
    payload: &[u8],
) -> Result<()> {
    let rh = unsafe { ring_header(base, off) };
    let tail = rh.tail.load(Ordering::Relaxed);

    let mut spins = 0u64;
    while tail.wrapping_sub(rh.head.load(Ordering::Acquire))
        >= ring_slots as u64
    {
        spins += 1;
        if spins >= SPIN_CAP {
            bail!(TimedOut, "ring full: consumer stalled");
        }
        ::core::hint::spin_loop();
    }

    let slot = unsafe { slot_at(base, off, slot_bytes, ring_slots, tail) };
    let header = SlotHeader {
        seq,
        checksum: checksum(payload),
        len: payload.len() as u32,
        flags,
        _pad: 0,
    };
    unsafe {
        ptr::write(slot.cast::<SlotHeader>(), header);
        copy_volatile(slot.add(SLOT_HDR), payload.as_ptr(), payload.len());
    }
    rh.tail.store(tail.wrapping_add(1), Ordering::Release);
    Ok(())
}

/// Blocks until a message is available, returning its cursor (sole consumer).
///
/// # Safety
/// `base`/`off` must denote a valid mapped ring; caller is the sole consumer.
unsafe fn ring_wait(base: *mut u8, off: u64) -> Result<u64> {
    let rh = unsafe { ring_header(base, off) };
    let head = rh.head.load(Ordering::Relaxed);

    let mut spins = 0u64;
    loop {
        if head != rh.tail.load(Ordering::Acquire) {
            return Ok(head);
        }
        spins += 1;
        if spins >= SPIN_CAP {
            bail!(TimedOut, "ring empty: peer stalled");
        }
        ::core::hint::spin_loop();
    }
}

/// Releases the slot at the current head (sole consumer).
///
/// # Safety
/// Must be called once per [`ring_wait`] by the ring's sole consumer.
unsafe fn ring_commit(base: *mut u8, off: u64) {
    let rh = unsafe { ring_header(base, off) };
    let head = rh.head.load(Ordering::Relaxed);
    rh.head.store(head.wrapping_add(1), Ordering::Release);
}

/// Deterministic request pattern: byte `i` of sequence `seq` is `(seq+i) &
/// 0xff`.
#[inline]
fn pattern_byte(seq: u64, i: usize) -> u8 {
    (seq.wrapping_add(i as u64) & 0xff) as u8
}

/// Produces one message by GENERATING `len` pattern bytes straight into the
/// shared slot, folding the checksum as it writes. Uses no staging buffer, so
/// the payload size is bounded only by the slot (physical), never by a fixed
/// buffer. Returns the checksum. Sole producer of `off`'s ring.
///
/// # Safety
/// `base`/`off` must denote a valid mapped ring; caller is the sole producer.
unsafe fn ring_produce_pattern(
    base: *mut u8,
    off: u64,
    slot_bytes: u32,
    ring_slots: u32,
    seq: u64,
    flags: u32,
    len: usize,
) -> Result<u32> {
    let rh = unsafe { ring_header(base, off) };
    let tail = rh.tail.load(Ordering::Relaxed);

    let mut spins = 0u64;
    while tail.wrapping_sub(rh.head.load(Ordering::Acquire))
        >= ring_slots as u64
    {
        spins += 1;
        if spins >= SPIN_CAP {
            bail!(TimedOut, "ring full: consumer stalled");
        }
        ::core::hint::spin_loop();
    }

    let slot = unsafe { slot_at(base, off, slot_bytes, ring_slots, tail) };
    let body = unsafe { slot.add(SLOT_HDR) };
    // Generate the pattern directly into the shared CXL slot, folding FNV-1a.
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < len {
        let b = pattern_byte(seq, i);
        unsafe { body.add(i).write_volatile(b) };
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    let header = SlotHeader {
        seq,
        checksum: h,
        len: len as u32,
        flags,
        _pad: 0,
    };
    unsafe { ptr::write(slot.cast::<SlotHeader>(), header) };
    rh.tail.store(tail.wrapping_add(1), Ordering::Release);
    Ok(h)
}

/// Folds the FNV-1a checksum over `len` bytes of a shared slot IN PLACE — the
/// same byte-serial fold every peer pays on every payload pass — reading the
/// shared bytes through word-wide volatile loads (byte-wide only at the
/// unaligned head and tail). No staging buffer, so arbitrarily large
/// responses verify without allocation.
///
/// # Safety
/// `body` must be valid for `len` bytes.
#[inline]
unsafe fn fold_in_place(body: *const u8, len: usize) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    // Byte-wide until the pointer is 8-byte aligned.
    while i < len && (body as usize + i) & 7 != 0 {
        h ^= unsafe { body.add(i).read_volatile() } as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    // Word-wide volatile loads over the aligned middle; the fold itself stays
    // byte-serial (FNV-1a is defined per byte), fed from the register.
    while i + 8 <= len {
        let w =
            u64::from_le(unsafe { body.add(i).cast::<u64>().read_volatile() });
        let mut j = 0;
        while j < 8 {
            h ^= ((w >> (8 * j)) & 0xff) as u32;
            h = h.wrapping_mul(0x0100_0193);
            j += 1;
        }
        i += 8;
    }
    // Byte-wide tail.
    while i < len {
        h ^= unsafe { body.add(i).read_volatile() } as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

/// Dynamically declares the region as shared memory: write the header + zero
/// the ring cursors. Run once before `ping`/`echo` attach. Slots are sized to
/// fit `payload` (no compiled-in cap); [`plan_geometry`] reports if the window
/// is physically too small.
fn init(base: *mut u8, size: usize, payload: usize) -> Result<()> {
    let (slot_bytes, ring_slots) = plan_geometry(size, payload)?;
    let layout = plan_layout(slot_bytes, ring_slots);

    unsafe {
        let req = ring_header(base, layout.req_off);
        req.head.store(0, Ordering::Relaxed);
        req.tail.store(0, Ordering::Relaxed);
        let resp = ring_header(base, layout.resp_off);
        resp.head.store(0, Ordering::Relaxed);
        resp.tail.store(0, Ordering::Relaxed);

        ptr::write(
            base.cast::<Header>(),
            Header {
                magic: MAGIC,
                region_size: size as u64,
                slot_bytes,
                ring_slots,
                req_off: layout.req_off,
                resp_off: layout.resp_off,
            },
        );
    }
    fence(Ordering::SeqCst);
    Ok(())
}

/// Attaches to an already-formatted region, returning its layout.
///
/// The header lives in peer-writable shared memory, so every field is validated
/// before it is trusted: a bad `ring_slots` would divide-by-zero in [`slot_at`]
/// and unaligned offsets would make `&RingHeader` misaligned.
fn attach(base: *mut u8, size: usize) -> Result<(u32, u32, u64, u64)> {
    let hdr = unsafe { ptr::read(base.cast::<Header>()) };
    if hdr.magic != MAGIC {
        bail!(
            InvalidData,
            "shared region not initialized (run init first)"
        );
    }
    if hdr.ring_slots == 0 || !hdr.ring_slots.is_power_of_two() {
        bail!(InvalidData, "bad ring_slots in header");
    }
    if (hdr.slot_bytes as usize) <= SLOT_HDR {
        bail!(InvalidData, "bad slot_bytes in header");
    }
    if hdr.req_off as usize % RING_ALIGN != 0
        || hdr.resp_off as usize % RING_ALIGN != 0
        || (hdr.req_off as usize) < HEADER_BYTES
    {
        bail!(InvalidData, "misaligned ring offset in header");
    }
    let ring = ring_region_bytes(hdr.slot_bytes, hdr.ring_slots);
    // The two rings must not overlap and must fit in the mapped region.
    if hdr.resp_off < hdr.req_off + ring as u64 {
        bail!(InvalidData, "overlapping rings in header");
    }
    let needed = hdr.resp_off as usize + ring;
    if needed > size {
        bail!(InvalidData, "region smaller than its header layout");
    }
    Ok((hdr.slot_bytes, hdr.ring_slots, hdr.req_off, hdr.resp_off))
}

/// Requester: send `count` checksummed round-trips and verify each in place.
fn ping(base: *mut u8, size: usize, count: u64, payload: usize) -> Result<u32> {
    let (slot_bytes, ring_slots, req_off, resp_off) = attach(base, size)?;
    let capacity = slot_bytes as usize - SLOT_HDR;
    if payload > capacity {
        bail!(
            InvalidInput,
            "payload {payload} exceeds slot capacity {capacity}; run init with \
             this payload so the region is formatted for it"
        );
    }

    for seq in 0..count {
        // Generate the request pattern straight into the shared request slot
        // (no staging buffer); the checksum comes back for the round-trip
        // check.
        let sent = unsafe {
            ring_produce_pattern(
                base, req_off, slot_bytes, ring_slots, seq, 0, payload,
            )?
        };

        let cursor = unsafe { ring_wait(base, resp_off)? };
        let slot =
            unsafe { slot_at(base, resp_off, slot_bytes, ring_slots, cursor) };
        let sh = unsafe { ptr::read(slot.cast::<SlotHeader>()) };
        // Validate the peer-written length before reading the body.
        if sh.len as usize > capacity {
            bail!(InvalidData, "response length exceeds slot capacity");
        }
        let body = unsafe { slot.add(SLOT_HDR) };

        // Verify the echoed response IN PLACE by re-folding the shared bytes —
        // the same verification fold every arm pays — with no staging buffer,
        // so any payload size verifies without allocation.
        let ok = sh.seq == seq
            && sh.len as usize == payload
            && sh.checksum == sent
            && unsafe { fold_in_place(body, payload) } == sent;
        unsafe { ring_commit(base, resp_off) };
        if !ok {
            bail!(InvalidData, "round-trip mismatch: echo corrupted payload");
        }
    }

    // Tell the responder to stop.
    let empty: [u8; 0] = [];
    unsafe {
        ring_produce(
            base,
            req_off,
            slot_bytes,
            ring_slots,
            count,
            FLAG_SHUTDOWN,
            &empty,
        )?;
    }
    Ok(count as u32)
}

/// Responder: echo every request back through the shared region until shutdown.
fn echo(base: *mut u8, size: usize) -> Result<u32> {
    let (slot_bytes, ring_slots, req_off, resp_off) = attach(base, size)?;

    let mut served: u32 = 0;
    loop {
        let cursor = unsafe { ring_wait(base, req_off)? };
        let slot =
            unsafe { slot_at(base, req_off, slot_bytes, ring_slots, cursor) };
        let sh = unsafe { ptr::read(slot.cast::<SlotHeader>()) };

        if sh.flags & FLAG_SHUTDOWN != 0 {
            unsafe { ring_commit(base, req_off) };
            break;
        }

        // The length comes from a peer-writable slot; validate it before
        // forming a slice, or a corrupt `len` would read out of bounds.
        if sh.len as usize > slot_bytes as usize - SLOT_HDR {
            bail!(InvalidData, "request length exceeds slot capacity");
        }

        // Read the request payload in place from the shared CXL pages.
        let payload = unsafe {
            slice::from_raw_parts(slot.add(SLOT_HDR), sh.len as usize)
        };
        if checksum(payload) != sh.checksum {
            bail!(InvalidData, "corrupted request across the medium");
        }

        unsafe {
            ring_produce(
                base, resp_off, slot_bytes, ring_slots, sh.seq, 0, payload,
            )?;
            ring_commit(base, req_off);
        }
        served = served.wrapping_add(1);
    }
    Ok(served)
}

// ---------------------------------------------------------------------------
// Guest entry point
// ---------------------------------------------------------------------------

/// Builds and runs the capability-bound consumer graph inside the guest.
///
/// The host supplies only scalar authority and geometry. The WebAssembly code
/// chooses the admitted `regionsrc ! noop` topology and materializes its ePipe
/// command in guest linear memory. Payload buffers remain host-carried.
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

/// Runs an ePipe graph owned by an actual WebAssembly guest.
///
/// The command is supplied at runtime in guest linear memory. The guest parses
/// it and asks the linked host ePipe module to execute it. A deployment can
/// therefore expose only capability-bound elements to this guest; payloads
/// handled by those host elements never need to enter guest linear memory.
#[export(namespace = "epipe", name = "run")]
pub async fn run_epipe(
    command_ptr: *const u8,
    command_len: usize,
) -> Result<()> {
    if command_len == 0 {
        bail!(InvalidInput, "ePipe command is empty");
    }
    if command_ptr.is_null() {
        bail!(InvalidInput, "ePipe command pointer is null");
    }

    // SAFETY: the host allocates this range in the current guest instance and
    // keeps the instance and allocation alive for the duration of the call.
    let bytes = unsafe { slice::from_raw_parts(command_ptr, command_len) };
    let command = str::from_utf8(bytes)?;
    EPipeCommand::new()?.eval_host(command).await
}

/// Host upcall the guest invokes to request sharing. The host remaps
/// `arena[window_off .. window_off+window_len)` of this guest's CXL-backed
/// linear memory onto the shared CXL partition (MAP_FIXED), so that window —
/// and only that window — aliases the peer guest's window. Returns the host
/// pointer of the now-shared window, or 0 on failure.
type ShareFn = extern "C" fn(window_off: u64, window_len: u64) -> u64;

/// The single guest export.
///
/// The guest's **entire linear memory is a CXL-backed arena** (`arena_base`,
/// `arena_len`). The guest **dynamically chooses a sub-region** of that arena
/// and asks the host (`share_fn`) to back exactly that window with the shared
/// CXL partition (`shared_len` bytes). Everything outside the window stays
/// private to this guest; the window becomes zero-copy shared with the peer.
///
/// Params (all `u64` so the host tuple and the guest's `#[repr(C)]` params
/// struct have an identical layout):
/// - `arena_base`/`arena_len`: this guest's CXL linear-memory arena,
/// - `share_fn`: host upcall pointer (native backend),
/// - `shared_len`: size of the shared window to request,
/// - `role`: 0=init, 1=ping, 2=echo,
/// - `count`/`payload`: round-trip parameters for `ping`.
#[export]
pub async fn cxl_share(
    arena_base: u64,
    arena_len: u64,
    share_fn: u64,
    shared_len: u64,
    role: u64,
    count: u64,
    payload: u64,
) -> Result<u32> {
    let arena_len = arena_len as usize;
    let shared_len = shared_len as usize;

    // Dynamically pick a sub-region of our own CXL arena, leaving private
    // margins on both sides, then ASK the host to share just that window.
    // Align to 2 MiB: a real /dev/dax device requires the mmap address to
    // match its (default 2 MiB) alignment, and host_share overlays this
    // window onto that device.
    let window_off = align_up(arena_len / 4, 2 * 1024 * 1024);
    if window_off == 0 || window_off + shared_len > arena_len {
        bail!(
            InvalidInput,
            "shared window does not fit in the guest arena"
        );
    }

    let share: ShareFn =
        unsafe { ::core::mem::transmute::<usize, ShareFn>(share_fn as usize) };
    let win = share(window_off as u64, shared_len as u64);
    if win == 0 {
        bail!(Other, "host refused the dynamic share request");
    }
    // The shared window must be exactly the sub-region of *our* arena we asked
    // for — only that window is shared; the rest of the arena stays private.
    if win != arena_base + window_off as u64 {
        bail!(Other, "host shared a different region than requested");
    }

    // `base` is inside our arena (arena_base + window_off) but now physically
    // backed by the shared CXL partition — the same pages the peer sees.
    let base = win as *mut u8;
    let size = shared_len;
    match role {
        ROLE_INIT => {
            init(base, size, payload as usize)?;
            Ok(0)
        }
        ROLE_PING => ping(base, size, count, payload as usize),
        ROLE_ECHO => echo(base, size),
        other => bail!(InvalidInput, "unknown role {other}"),
    }
}
