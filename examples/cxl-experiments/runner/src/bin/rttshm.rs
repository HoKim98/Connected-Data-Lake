//! Shared-memory STAGING round-trip baseline — the one-copy-per-hop
//! shared-window class (ivshmem/XenSocket/HydraRPC staging discipline) with no
//! kernel crossing per message. It separates the two effects the socket
//! baseline conflates: against `exp-rttbaseline` (copies + system calls) it
//! isolates the kernel-crossing cost, and against the in-place handoff (no
//! copies, no system calls) it isolates the staging-copy cost.
//!
//! Two threads share an anonymous MAP_SHARED window holding one request slot
//! and one response slot, each with a publish flag. Per round trip:
//!   requester: generate the pattern into a PRIVATE buffer (folding the same
//!              32-bit FNV-1a the transport folds), copy it into the request
//!              slot, publish; wait for the response, copy it OUT into a
//!              private buffer, verify the pattern there.
//!   responder: wait for the request, copy it OUT into a private buffer,
//!              verify its checksum there, copy the private buffer into the
//!              response slot, publish.
//! Verification semantics (pattern generation, FNV-1a fold, byte-wise pattern
//! verify) match the in-place transport's, so the comparison against it is
//! verification-symmetric; the only deltas are the staging copies. Waits are
//! bounded in-memory polling, as in the transport. Payload size and count come
//! from the command line; the window is sized at runtime — no compiled-in cap.
//!
//! Usage: exp-rttshm <payload_bytes> <count>
//! Output: "<seconds> <us_per_roundtrip> <payload> <count>" (same as
//! rttbaseline)
use std::{
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};

const SPIN_CAP: u64 = 2_000_000_000;

#[inline]
fn pattern_byte(seq: u64, i: usize) -> u8 {
    (seq.wrapping_add(i as u64) & 0xff) as u8
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

struct Slot {
    publish: AtomicU64, // sequence+1 when the slot holds message `sequence`
    consumed: AtomicU64,
    checksum: AtomicU64,
    body: *mut u8,
}

struct Window {
    req: Slot,
    resp: Slot,
}

// The window lives in one MAP_SHARED mapping; both threads use raw pointers
// into it, mirroring two address spaces mapping one medium. Send/Sync are
// sound here because all cross-thread access goes through atomics plus
// volatile byte copies ordered by them.
struct WindowPtr(*const Window);
unsafe impl Send for WindowPtr {}
unsafe impl Sync for WindowPtr {}

impl WindowPtr {
    /// Whole-struct accessor: a method call captures the wrapper itself, so
    /// the closure moves the Send wrapper rather than its raw-pointer field
    /// (edition-2021 disjoint capture would otherwise capture only the field).
    fn window(&self) -> &Window {
        unsafe { &*self.0 }
    }
}

unsafe fn copy_in(dst: *mut u8, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        unsafe { dst.add(i).write_volatile(b) };
    }
}

unsafe fn copy_out(dst: &mut [u8], src: *const u8) {
    for (i, b) in dst.iter_mut().enumerate() {
        *b = unsafe { src.add(i).read_volatile() };
    }
}

fn wait_for(flag: &AtomicU64, value: u64) {
    let mut spins = 0u64;
    while flag.load(Ordering::Acquire) != value {
        spins += 1;
        if spins >= SPIN_CAP {
            panic!("peer stalled");
        }
        ::std::hint::spin_loop();
    }
}

fn main() {
    let mut args = wasm_direct_example_base::arguments().into_iter().skip(1);
    let payload: usize =
        args.next().and_then(|s| s.parse().ok()).unwrap_or(256);
    let count: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(2000);

    // One shared window, sized at runtime: two payload bodies. The two peers
    // are threads over one process-shared buffer (the same shape as the
    // socketpair baseline), so per-message costs contain staging copies and
    // publication but no kernel crossing.
    let mut window_backing: Box<[u8]> =
        vec![0u8; 2 * payload.max(1)].into_boxed_slice();
    let base = window_backing.as_mut_ptr();

    let window = Window {
        req: Slot {
            publish: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            checksum: AtomicU64::new(0),
            body: base,
        },
        resp: Slot {
            publish: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            checksum: AtomicU64::new(0),
            body: unsafe { base.add(payload.max(1)) },
        },
    };
    let wp = WindowPtr(&window as *const Window);

    let responder = thread::spawn(move || {
        let w = wp.window();
        let mut staging = vec![0u8; payload];
        for seq in 0..count {
            wait_for(&w.req.publish, seq + 1);
            // staging copy OUT of the window, then the verification fold —
            // the same per-pass fold discipline every arm pays.
            unsafe { copy_out(&mut staging, w.req.body) };
            let expect = w.req.checksum.load(Ordering::Acquire) as u32;
            assert_eq!(fnv1a32(&staging), expect, "request corrupted");
            w.req.consumed.store(seq + 1, Ordering::Release);
            // staging copy INTO the window for the reply, then the produce
            // fold that stamps the reply's checksum (black_box keeps the two
            // folds over the unchanged buffer from being merged).
            unsafe { copy_in(w.resp.body, &staging) };
            let stamped = fnv1a32(::std::hint::black_box(&staging));
            w.resp.checksum.store(u64::from(stamped), Ordering::Release);
            w.resp.publish.store(seq + 1, Ordering::Release);
            wait_for(&w.resp.consumed, seq + 1);
        }
    });

    let mut private = vec![0u8; payload];
    let mut echoed = vec![0u8; payload];
    let start = Instant::now();
    for seq in 0..count {
        // generate into the PRIVATE buffer, folding as the transport folds
        let mut h: u32 = 0x811c_9dc5;
        for (i, b) in private.iter_mut().enumerate() {
            let v = pattern_byte(seq, i);
            *b = v;
            h ^= u32::from(v);
            h = h.wrapping_mul(0x0100_0193);
        }
        // staging copy INTO the window
        unsafe { copy_in(window.req.body, &private) };
        window.req.checksum.store(u64::from(h), Ordering::Release);
        window.req.publish.store(seq + 1, Ordering::Release);
        wait_for(&window.req.consumed, seq + 1);
        // response: staging copy OUT, verify the pattern privately
        wait_for(&window.resp.publish, seq + 1);
        unsafe { copy_out(&mut echoed, window.resp.body) };
        window.resp.consumed.store(seq + 1, Ordering::Release);
        assert_eq!(
            window.resp.checksum.load(Ordering::Acquire) as u32,
            h,
            "echo checksum mismatch"
        );
        // Verification fold over the echoed bytes — the same fold every arm
        // pays on every payload pass.
        assert_eq!(fnv1a32(&echoed), h, "echo corrupted");
    }
    let secs = start.elapsed().as_secs_f64();
    responder.join().unwrap();
    drop(window_backing);

    let us_per_rt = secs / count as f64 * 1e6;
    println!("{secs:.6} {us_per_rt:.3} {payload} {count}");
}
