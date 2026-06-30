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
//! 2. The **other guest dynamically attaches a same-size shared region** — roles
//!    `ping`/`echo` recompute the identical layout from the region size.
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

use core::{
    mem::size_of,
    ptr, slice,
    sync::atomic::{AtomicU64, Ordering, fence},
};

use wasm_direct_core::{
    error::bail,
    export,
    result::Result,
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

const DEFAULT_SLOT_BYTES: u32 = 4096;
const DEFAULT_RING_SLOTS: u32 = 256;

/// Largest payload the fixed guest stack buffer can hold.
const MAX_PAYLOAD: usize = 4096;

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
/// vectorized `memcpy` may pick a CPU path that faults under some emulated CPUs.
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

/// Byte-wise volatile equality (avoids libc `memcmp` for the same reasons as
/// [`copy_volatile`]).
///
/// # Safety
/// `a`/`b` must be valid for `len` bytes.
#[inline]
unsafe fn bytes_eq_volatile(a: *const u8, b: *const u8, len: usize) -> bool {
    let mut i = 0;
    while i < len {
        if unsafe { a.add(i).read_volatile() != b.add(i).read_volatile() } {
            return false;
        }
        i += 1;
    }
    true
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
    while tail.wrapping_sub(rh.head.load(Ordering::Acquire)) >= ring_slots as u64
    {
        spins += 1;
        if spins >= SPIN_CAP {
            bail!(TimedOut, "ring full: consumer stalled");
        }
        core::hint::spin_loop();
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
        core::hint::spin_loop();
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

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

/// Dynamically declares the region as shared memory: write the header + zero the
/// ring cursors. Run once before `ping`/`echo` attach.
fn init(base: *mut u8, size: usize) -> Result<()> {
    let slot_bytes = DEFAULT_SLOT_BYTES;
    let ring_slots = DEFAULT_RING_SLOTS;
    let layout = plan_layout(slot_bytes, ring_slots);
    if size < layout.total {
        bail!(InvalidInput, "shared region too small to format");
    }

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
        bail!(InvalidData, "shared region not initialized (run init first)");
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
    if payload > capacity || payload > MAX_PAYLOAD {
        bail!(InvalidInput, "payload exceeds slot capacity");
    }

    let mut buf = [0u8; MAX_PAYLOAD];
    for seq in 0..count {
        let p = &mut buf[..payload];
        for (i, b) in p.iter_mut().enumerate() {
            *b = (seq.wrapping_add(i as u64) & 0xff) as u8;
        }
        let sent = checksum(p);

        unsafe {
            ring_produce(base, req_off, slot_bytes, ring_slots, seq, 0, p)?;
        }

        let cursor = unsafe { ring_wait(base, resp_off)? };
        let slot =
            unsafe { slot_at(base, resp_off, slot_bytes, ring_slots, cursor) };
        let sh = unsafe { ptr::read(slot.cast::<SlotHeader>()) };
        // Validate the peer-written length before forming a slice.
        if sh.len as usize > capacity {
            bail!(InvalidData, "response length exceeds slot capacity");
        }
        let resp =
            unsafe { slice::from_raw_parts(slot.add(SLOT_HDR), sh.len as usize) };

        let ok = sh.seq == seq
            && sh.len as usize == payload
            && sh.checksum == sent
            && checksum(resp) == sent
            && unsafe { bytes_eq_volatile(resp.as_ptr(), p.as_ptr(), payload) };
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
        let payload =
            unsafe { slice::from_raw_parts(slot.add(SLOT_HDR), sh.len as usize) };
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

/// Host upcall the guest invokes to request sharing. The host remaps
/// `arena[window_off .. window_off+window_len)` of this guest's CXL-backed
/// linear memory onto the shared CXL partition (MAP_FIXED), so that window — and
/// only that window — aliases the peer guest's window. Returns the host pointer
/// of the now-shared window, or 0 on failure.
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

    // Dynamically pick a sub-region of our own CXL arena, leaving private margins
    // on both sides, then ASK the host to share just that window. Align to 2 MiB:
    // a real /dev/dax device requires the mmap address to match its (default
    // 2 MiB) alignment, and host_share overlays this window onto that device.
    let window_off = align_up(arena_len / 4, 2 * 1024 * 1024);
    if window_off == 0 || window_off + shared_len > arena_len {
        bail!(InvalidInput, "shared window does not fit in the guest arena");
    }

    let share: ShareFn =
        unsafe { core::mem::transmute::<usize, ShareFn>(share_fn as usize) };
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
            init(base, size)?;
            Ok(0)
        }
        ROLE_PING => ping(base, size, count, payload as usize),
        ROLE_ECHO => echo(base, size),
        other => bail!(InvalidInput, "unknown role {other}"),
    }
}
