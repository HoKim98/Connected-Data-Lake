//! `wasm-direct-example-cxl-guest` — a wasm-direct **guest** that shares CXL
//! memory zero-copy.
//!
//! This crate is a guest sandbox module: `#![no_std]`, built as a native `.so`
//! or to `wasm32`, exposing `#[export] async` entry points. The host
//! `wasm-direct-example-cxl` loads and drives it.
//!
//! The demo runs the task end-to-end:
//!
//! 1. A guest **dynamically declares a region as shared memory** — role `init`
//!    formats the shared region's layout (header + two SPSC rings) at runtime.
//! 2. The **other guest dynamically attaches a same-size shared region** —
//!    roles `ping`/`echo` recompute the identical layout from the region size.
//! 3. Both guests operate on the **same physical CXL pages**: the host runner
//!    maps the CXL dax device (`MAP_SHARED`) and hands each guest the base
//!    pointer of that mapping. Two guests in two VMs therefore read and write
//!    the very same CXL bytes **in place** — zero-copy across guests. Both ends
//!    fold a checksum over every payload, so the bytes cross intact and
//!    unserialized.
//!
//! The runtime maps the devices: the `no_std` guest receives the mapped shared
//! region as a raw pointer and runs the lock-free producer/consumer protocol
//! over it.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod consts;

use alloc::format;
use core::{
    ptr, slice, str,
    sync::atomic::{AtomicU64, Ordering, fence},
};

use wasm_direct_core::{
    epipe::EPipeCommand,
    error::bail,
    export,
    primitive::{Primitive, ShortPrimitive, SplitPrimitive, U64Primitive},
    result::Result,
};

use crate::consts::{
    DEFAULT_RING_SLOTS, DEFAULT_SLOT_BYTES, FLAG_SHUTDOWN, FNV_OFFSET,
    FNV_PRIME, HEADER_BYTES, MAGIC, RING_ALIGN, RING_HDR, ROLE_ECHO, ROLE_INIT,
    ROLE_PING, SLOT_HDR, SPIN_CAP, WINDOW_ALIGN,
};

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

struct LayoutPlan {
    req_off: usize,
    resp_off: usize,
    total: usize,
}

#[inline]
const fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

#[inline]
fn ring_region_bytes(slot_bytes: u32, ring_slots: u32) -> usize {
    align_up(
        RING_HDR + ring_slots.to_usize() * slot_bytes.to_usize(),
        RING_ALIGN,
    )
}

#[inline]
fn plan_layout(slot_bytes: u32, ring_slots: u32) -> LayoutPlan {
    let ring = ring_region_bytes(slot_bytes, ring_slots);
    let req_off = HEADER_BYTES;
    let resp_off = req_off + ring;
    let total = resp_off + ring;
    LayoutPlan {
        req_off,
        resp_off,
        total,
    }
}

/// Derives the on-medium geometry for a window of `size` bytes that must carry
/// a largest round-trip `payload`. Slots fit the payload (with a small floor);
/// the ring depth is the largest power of two (at least two, capped at
/// [`DEFAULT_RING_SLOTS`]) whose two rings plus the header fit the window. The
/// physical window size is therefore the one bound on the payload, and this
/// function reports it explicitly.
fn plan_geometry(size: usize, payload: usize) -> Result<(u32, u32)> {
    let slot_bytes = align_up(payload + SLOT_HDR, RING_ALIGN)
        .max(DEFAULT_SLOT_BYTES.to_usize());
    let Some(slot_bytes) = slot_bytes.try_to_u32() else {
        bail!(
            InvalidInput,
            "payload {payload} too large for a 32-bit slot"
        );
    };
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

/// Borrows the cursor pair of the lock-free SPSC ring that starts at `off`.
///
/// # Safety
/// `base`/`off` must denote a ring formatted by [`init`].
#[inline]
unsafe fn ring_header<'a>(base: *mut u8, off: usize) -> &'a RingHeader {
    unsafe { &*base.add(off).cast::<RingHeader>() }
}

#[inline]
unsafe fn slot_at(
    base: *mut u8,
    off: usize,
    slot_bytes: u32,
    ring_slots: u32,
    cursor: u64,
) -> *mut u8 {
    let idx = (cursor % u64::from(ring_slots)).low_half().to_usize();
    unsafe { base.add(off + RING_HDR + idx * slot_bytes.to_usize()) }
}

/// Byte-wise volatile copy. It stands in for `ptr::copy_nonoverlapping`
/// (which lowers to libc `memcpy`) because (a) the destination is
/// device-mapped CXL memory, where volatile access is the correct semantics,
/// and (b) glibc's vectorized `memcpy` picks CPU paths that fault under some
/// emulated CPUs.
///
/// # Safety
/// `dst`/`src` must be valid for `len` bytes.
#[inline]
unsafe fn copy_volatile(dst: *mut u8, src: *const u8, len: usize) {
    for i in 0..len {
        unsafe { dst.add(i).write_volatile(src.add(i).read_volatile()) };
    }
}

/// One FNV-1a (32-bit) step: folds byte `b` into the accumulator `h`.
#[inline]
fn fnv_step(h: u32, b: u8) -> u32 {
    (h ^ u32::from(b)).wrapping_mul(FNV_PRIME)
}

/// Spins until `ready` answers `true`, and bails out with `stalled` after
/// [`SPIN_CAP`] spins as the deadlock backstop.
#[inline]
fn spin_until(mut ready: impl FnMut() -> bool, stalled: &str) -> Result<()> {
    let mut spins = 0u64;
    while !ready() {
        spins += 1;
        if spins >= SPIN_CAP {
            bail!(TimedOut, "{stalled}");
        }
        ::core::hint::spin_loop();
    }
    Ok(())
}

/// Waits for a free slot in `off`'s ring and answers the tail cursor together
/// with the slot it names.
///
/// # Safety
/// `base`/`off` must denote a mapped ring; the caller is its sole producer.
unsafe fn ring_reserve(
    base: *mut u8,
    off: usize,
    slot_bytes: u32,
    ring_slots: u32,
) -> Result<(u64, *mut u8)> {
    let rh = unsafe { ring_header(base, off) };
    let tail = rh.tail.load(Ordering::Relaxed);
    spin_until(
        || {
            tail.wrapping_sub(rh.head.load(Ordering::Acquire))
                < u64::from(ring_slots)
        },
        "ring full: consumer stalled",
    )?;
    let slot = unsafe { slot_at(base, off, slot_bytes, ring_slots, tail) };
    Ok((tail, slot))
}

/// Stamps `header` into the reserved `slot` and publishes the slot.
///
/// # Safety
/// `slot` and `tail` must come from one [`ring_reserve`] on `off`'s ring.
unsafe fn ring_publish(
    base: *mut u8,
    off: usize,
    tail: u64,
    slot: *mut u8,
    header: SlotHeader,
) {
    unsafe { ptr::write(slot.cast::<SlotHeader>(), header) };
    let rh = unsafe { ring_header(base, off) };
    rh.tail.store(tail.wrapping_add(1), Ordering::Release);
}

/// Blocks until a message is available, returning its cursor (sole consumer).
///
/// # Safety
/// `base`/`off` must denote a valid mapped ring; caller is the sole consumer.
unsafe fn ring_wait(base: *mut u8, off: usize) -> Result<u64> {
    let rh = unsafe { ring_header(base, off) };
    let head = rh.head.load(Ordering::Relaxed);
    spin_until(
        || head != rh.tail.load(Ordering::Acquire),
        "ring empty: peer stalled",
    )?;
    Ok(head)
}

/// Releases the slot at the current head (sole consumer).
///
/// # Safety
/// Must be called once per [`ring_wait`] by the ring's sole consumer.
unsafe fn ring_commit(base: *mut u8, off: usize) {
    let rh = unsafe { ring_header(base, off) };
    let head = rh.head.load(Ordering::Relaxed);
    rh.head.store(head.wrapping_add(1), Ordering::Release);
}

/// Deterministic request pattern: byte `i` of sequence `seq` is `(seq+i) &
/// 0xff`.
#[inline]
fn pattern_byte(seq: u64, i: usize) -> u8 {
    seq.wrapping_add(i.to_u64())
        .low_half()
        .low_half()
        .low_half()
}

/// Produces one message by generating `len` pattern bytes straight into the
/// shared slot, folding the checksum as it writes, and answers the checksum.
/// The bytes skip any staging buffer, so the slot (physical) is the one bound
/// on the payload size. Sole producer of `off`'s ring.
///
/// # Safety
/// `base`/`off` must denote a valid mapped ring; caller is the sole producer.
unsafe fn ring_produce_pattern(
    base: *mut u8,
    off: usize,
    slot_bytes: u32,
    ring_slots: u32,
    seq: u64,
    len: usize,
) -> Result<u32> {
    let Some(slot_len) = len.try_to_u32() else {
        bail!(InvalidInput, "payload exceeds a 32-bit slot length");
    };
    let (tail, slot) =
        unsafe { ring_reserve(base, off, slot_bytes, ring_slots)? };
    let body = unsafe { slot.add(SLOT_HDR) };
    let mut h = FNV_OFFSET;
    for i in 0..len {
        let b = pattern_byte(seq, i);
        unsafe { body.add(i).write_volatile(b) };
        h = fnv_step(h, b);
    }
    let header = SlotHeader {
        seq,
        checksum: h,
        len: slot_len,
        flags: 0,
        _pad: 0,
    };
    unsafe { ring_publish(base, off, tail, slot, header) };
    Ok(h)
}

/// Folds the FNV-1a checksum over `len` bytes of a shared slot IN PLACE — the
/// same byte-serial fold every peer pays on every payload pass — reading the
/// shared bytes through word-wide volatile loads (byte-wide at the unaligned
/// head and tail). The fold skips any staging buffer, so arbitrarily large
/// payloads fold without allocation.
///
/// The three passes below are the head that walks bytes until the pointer is
/// eight-byte aligned, the aligned middle whose word-wide loads feed a fold
/// that stays byte-serial because FNV-1a is defined per byte, and the tail
/// that walks the bytes short of a whole word.
///
/// # Safety
/// `body` must be valid for `len` bytes.
#[inline]
unsafe fn fold_in_place(body: *const u8, len: usize) -> u32 {
    let mut h = FNV_OFFSET;
    let mut i = 0;
    while i < len && !(body.addr() + i).is_multiple_of(8) {
        h = fnv_step(h, unsafe { body.add(i).read_volatile() });
        i += 1;
    }
    while i + 8 <= len {
        let word = unsafe { body.add(i).cast::<u64>().read_volatile() };
        for b in word.to_ne_bytes() {
            h = fnv_step(h, b);
        }
        i += 8;
    }
    while i < len {
        h = fnv_step(h, unsafe { body.add(i).read_volatile() });
        i += 1;
    }
    h
}

/// Dynamically declares the region as shared memory: write the header + zero
/// the ring cursors. Run once before `ping`/`echo` attach. Slots fit
/// `payload`, and [`plan_geometry`] reports a window physically too small for
/// it.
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
                region_size: size.to_u64(),
                slot_bytes,
                ring_slots,
                req_off: layout.req_off.to_u64(),
                resp_off: layout.resp_off.to_u64(),
            },
        );
    }
    fence(Ordering::SeqCst);
    Ok(())
}

/// Attaches to an already-formatted region, returning its layout.
///
/// The header lives in peer-writable shared memory, so every field passes a
/// check before use: a bad `ring_slots` would divide by zero in [`slot_at`]
/// and unaligned offsets would misalign `&RingHeader`. The two rings stay
/// apart the same way — each disjoint from the other and both inside the
/// mapped region.
fn attach(base: *mut u8, size: usize) -> Result<(u32, u32, usize, usize)> {
    let hdr = unsafe { ptr::read(base.cast::<Header>()) };
    if hdr.magic != MAGIC {
        bail!(
            InvalidData,
            "shared region lacks the init format (run init first)"
        );
    }
    if hdr.ring_slots == 0 || !hdr.ring_slots.is_power_of_two() {
        bail!(InvalidData, "bad ring_slots in header");
    }
    if hdr.slot_bytes.to_usize() <= SLOT_HDR {
        bail!(InvalidData, "bad slot_bytes in header");
    }
    let (Some(req_off), Some(resp_off)) =
        (hdr.req_off.try_to_usize(), hdr.resp_off.try_to_usize())
    else {
        bail!(
            InvalidData,
            "ring offset in header is past this address space"
        );
    };
    if !req_off.is_multiple_of(RING_ALIGN)
        || !resp_off.is_multiple_of(RING_ALIGN)
        || req_off < HEADER_BYTES
    {
        bail!(InvalidData, "misaligned ring offset in header");
    }
    let ring = ring_region_bytes(hdr.slot_bytes, hdr.ring_slots);
    if resp_off < req_off + ring {
        bail!(InvalidData, "overlapping rings in header");
    }
    let needed = resp_off + ring;
    if needed > size {
        bail!(InvalidData, "region smaller than its header layout");
    }
    Ok((hdr.slot_bytes, hdr.ring_slots, req_off, resp_off))
}

/// Requester: send `count` checksummed round-trips and check each in place.
///
/// Each request pattern goes straight into the shared request slot, skipping
/// any staging buffer, and the checksum that generation returns is what the
/// response is held to. A response arrives from a peer-writable slot, so its
/// length meets the slot capacity before the body is read, and the body is
/// then re-folded in place from the shared bytes — the same fold every arm
/// pays — so a payload of any size checks out without allocation. The run
/// closes by asking the responder to stop.
fn ping(base: *mut u8, size: usize, count: u64, payload: usize) -> Result<u32> {
    let (slot_bytes, ring_slots, req_off, resp_off) = attach(base, size)?;
    let capacity = slot_bytes.to_usize() - SLOT_HDR;
    if payload > capacity {
        bail!(
            InvalidInput,
            "payload {payload} exceeds slot capacity {capacity}; run init with \
             this payload so the region is formatted for it"
        );
    }

    for seq in 0..count {
        let sent = unsafe {
            ring_produce_pattern(
                base, req_off, slot_bytes, ring_slots, seq, payload,
            )?
        };

        let cursor = unsafe { ring_wait(base, resp_off)? };
        let slot =
            unsafe { slot_at(base, resp_off, slot_bytes, ring_slots, cursor) };
        let sh = unsafe { ptr::read(slot.cast::<SlotHeader>()) };
        if sh.len.to_usize() > capacity {
            bail!(InvalidData, "response length exceeds slot capacity");
        }
        let body = unsafe { slot.add(SLOT_HDR) };

        let ok = sh.seq == seq
            && sh.len.to_usize() == payload
            && sh.checksum == sent
            && unsafe { fold_in_place(body, payload) } == sent;
        unsafe { ring_commit(base, resp_off) };
        if !ok {
            bail!(InvalidData, "round-trip mismatch: echo corrupted payload");
        }
    }

    let (tail, slot) =
        unsafe { ring_reserve(base, req_off, slot_bytes, ring_slots)? };
    let shutdown = SlotHeader {
        seq: count,
        checksum: FNV_OFFSET,
        len: 0,
        flags: FLAG_SHUTDOWN,
        _pad: 0,
    };
    unsafe { ring_publish(base, req_off, tail, slot, shutdown) };
    let Some(served) = count.try_to_u32() else {
        bail!(
            InvalidInput,
            "round-trip count {count} is past a 32-bit tally"
        );
    };
    Ok(served)
}

/// Responder: echo every request back through the shared region until shutdown.
///
/// The length of each request comes from a peer-writable slot, so it is held
/// to the slot capacity before the body is read; a corrupt length would
/// otherwise read past the slot. The payload folds in place from the shared
/// pages and copies from there into the response slot.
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

        let len = sh.len.to_usize();
        if len > slot_bytes.to_usize() - SLOT_HDR {
            bail!(InvalidData, "request length exceeds slot capacity");
        }
        let body = unsafe { slot.add(SLOT_HDR) };
        if unsafe { fold_in_place(body, len) } != sh.checksum {
            bail!(InvalidData, "corrupted request across the medium");
        }

        let header = SlotHeader {
            seq: sh.seq,
            checksum: sh.checksum,
            len: sh.len,
            flags: 0,
            _pad: 0,
        };
        unsafe {
            let (tail, reply) =
                ring_reserve(base, resp_off, slot_bytes, ring_slots)?;
            copy_volatile(reply.add(SLOT_HDR), body, len);
            ring_publish(base, resp_off, tail, reply, header);
            ring_commit(base, req_off);
        }
        served = served.wrapping_add(1);
    }
    Ok(served)
}

/// Builds and runs the capability-bound consumer graph inside the guest.
///
/// The host supplies only scalar authority and geometry. The WebAssembly code
/// chooses the admitted `regionsrc ! noop` topology and materializes its ePipe
/// command in guest linear memory. Payload buffers remain host-carried.
#[export(namespace = "epipe", name = "consume")]
#[allow(
    clippy::too_many_arguments,
    reason = "the host hands the authority and the geometry as one scalar each"
)]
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
    EPipeCommand::new().eval(&command).await
}

/// Runs an ePipe graph owned by an actual WebAssembly guest.
///
/// The command arrives at runtime in guest linear memory. The guest parses it
/// and asks the linked host ePipe module to execute it. A deployment therefore
/// exposes exactly the capability-bound elements it chooses to this guest, and
/// payloads handled by those host elements stay outside guest linear memory.
#[export(namespace = "epipe", name = "run")]
#[allow(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the host allocates the command range in this guest instance and \
              keeps it alive for the call"
)]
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
    EPipeCommand::new().eval(command).await
}

/// Host upcall the guest invokes to request sharing. The host remaps
/// `arena[window_off .. window_off+window_len)` of this guest's CXL-backed
/// linear memory onto the shared CXL partition (MAP_FIXED), so that window —
/// and only that window — aliases the peer guest's window. Returns the host
/// pointer of the now-shared window, or 0 on failure.
type ShareFn = extern "C" fn(window_off: u64, window_len: u64) -> u64;

/// The guest export the `init`, `ping` and `echo` roles enter.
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
///
/// The window is picked a quarter of the way into the arena, leaving private
/// margins on both sides, and aligned to [`WINDOW_ALIGN`] because a real
/// `/dev/dax` device requires the mmap address to match its default alignment
/// and the host overlays this window onto that device. The host must answer
/// with exactly the sub-region asked for — only that window is shared, the
/// rest of the arena stays private — and the pointer it answers, though it
/// sits inside the arena at `arena_base + window_off`, is from then on backed
/// by the shared CXL partition: the very pages the peer sees.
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
    let (Some(arena_len), Some(shared_len), Some(payload), Some(share_addr)) = (
        arena_len.try_to_usize(),
        shared_len.try_to_usize(),
        payload.try_to_usize(),
        share_fn.try_to_usize(),
    ) else {
        bail!(
            InvalidInput,
            "host geometry is past this guest's address space"
        );
    };

    let window_off = align_up(arena_len / 4, WINDOW_ALIGN);
    if window_off == 0 || window_off + shared_len > arena_len {
        bail!(InvalidInput, "shared window overflows the guest arena");
    }

    let share: ShareFn =
        unsafe { ::core::mem::transmute::<usize, ShareFn>(share_addr) };
    let win = share(window_off.to_u64(), shared_len.to_u64());
    if win == 0 {
        bail!(Other, "host rejected the dynamic share request");
    }
    if win != arena_base + window_off.to_u64() {
        bail!(Other, "host shared a different region than requested");
    }

    let Some(win) = win.try_to_usize() else {
        bail!(Other, "host shared a window past this address space");
    };
    let base = ptr::with_exposed_provenance_mut::<u8>(win);
    match role {
        ROLE_INIT => {
            init(base, shared_len, payload)?;
            Ok(0)
        }
        ROLE_PING => ping(base, shared_len, count, payload),
        ROLE_ECHO => echo(base, shared_len),
        other => bail!(InvalidInput, "unknown role {other}"),
    }
}
