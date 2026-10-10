//! Shared-memory staging round-trip baseline: the one-copy-per-hop
//! shared-window class (ivshmem/XenSocket/HydraRPC staging discipline) with
//! zero kernel crossings per message. It separates the two effects the socket
//! baseline conflates: against `exp-rttbaseline` (copies plus system calls)
//! it isolates the kernel-crossing cost, and against the in-place handoff
//! (zero copies, zero system calls) it isolates the staging-copy cost.
//!
//! Two threads share one window holding one request slot and one response
//! slot, each with a publish flag. Per round trip:
//!   requester: generate the pattern into a private buffer (folding the same
//!              32-bit FNV-1a the transport folds), copy it into the request
//!              slot, publish; wait for the response, copy it out into a
//!              private buffer, compare the pattern there.
//!   responder: wait for the request, copy it out into a private buffer,
//!              compare its checksum there, copy the private buffer into the
//!              response slot, publish.
//! The fold semantics (pattern generation, FNV-1a fold, byte-wise pattern
//! compare) match the in-place transport's, so the comparison against it is
//! fold-symmetric; the staging copies are the one delta. Waits are bounded
//! in-memory polling, as in the transport. Payload size and count come from
//! the command line, and the window takes its size at run time.
//!
//! Usage: exp-rttshm <payload_bytes> <count> [--output PATH]
//! Output: "<seconds> <us_per_roundtrip> <payload> <count>" (same as
//! exp-rttbaseline)
use std::{
    hint::{black_box, spin_loop},
    io,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::Instant,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{
    consts::SPIN_CAP, emit, execute, fnv1a32, pattern,
};

struct Slot {
    /// Sequence plus one once the slot holds message `sequence`.
    publish: AtomicU64,
    consumed: AtomicU64,
    checksum: AtomicU64,
    body: *mut u8,
}

struct Window {
    req: Slot,
    resp: Slot,
}

/// The window both threads reach through raw pointers, mirroring two address
/// spaces mapping one medium.
struct WindowPtr(*const Window);

// SAFETY: every cross-thread access goes through atomics plus volatile byte
// copies those atomics order.
unsafe impl Send for WindowPtr {}
// SAFETY: as for `Send`.
unsafe impl Sync for WindowPtr {}

impl WindowPtr {
    /// Whole-struct accessor: a method call captures the wrapper itself, so
    /// the closure moves the Send wrapper rather than its raw-pointer field
    /// (edition-2021 disjoint capture otherwise captures the field alone).
    fn window(&self) -> &Window {
        // SAFETY: the window outlives both threads.
        unsafe { &*self.0 }
    }
}

/// Copies `src` into the window body at `dst`.
///
/// # Safety
///
/// `dst` addresses `src.len()` writable bytes of the window.
unsafe fn copy_in(dst: *mut u8, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        // SAFETY: the caller guarantees the span.
        unsafe { dst.add(i).write_volatile(b) };
    }
}

/// Copies the window body at `src` into `dst`.
///
/// # Safety
///
/// `src` addresses `dst.len()` readable bytes of the window.
unsafe fn copy_out(dst: &mut [u8], src: *const u8) {
    for (i, b) in dst.iter_mut().enumerate() {
        // SAFETY: the caller guarantees the span.
        *b = unsafe { src.add(i).read_volatile() };
    }
}

fn wait_for(flag: &AtomicU64, value: u64) {
    let mut spins = 0u64;
    while flag.load(Ordering::Acquire) != value {
        spins += 1;
        assert!(spins < SPIN_CAP, "peer stalled");
        spin_loop();
    }
}

/// Round trips one payload through a shared staging window.
#[derive(Parser)]
#[command(about = "Measure the shared-memory staging round-trip latency")]
struct Arguments {
    /// Payload bytes per message.
    #[arg(default_value_t = 256)]
    payload: usize,
    /// Round trips to time.
    #[arg(default_value_t = 2000)]
    count: u32,
    /// File the result line appends to; the log when unset.
    #[arg(long)]
    output: Option<PathBuf>,

    /// The log level and export of every event the tool records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() -> ExitCode {
    let Arguments {
        payload,
        count,
        output: path,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    execute(|| {
        let line = round_trips(payload, count)?;
        emit(path.as_deref(), format_args!("{line}"))
    })
}

/// Runs `count` round trips of `payload` bytes and answers the result line.
fn round_trips(payload: usize, count: u32) -> io::Result<String> {
    let rounds = u64::from(count);
    // One shared window sized at run time: two payload bodies. The two peers
    // are threads over one process-shared buffer (the same shape as the
    // socketpair baseline), so per-message costs contain staging copies and
    // publication with zero kernel crossings.
    let slot_bytes = payload.max(1);
    let mut window_backing: Box<[u8]> =
        vec![0u8; 2 * slot_bytes].into_boxed_slice();
    let base = window_backing.as_mut_ptr();

    let slot = |body| Slot {
        publish: AtomicU64::new(0),
        consumed: AtomicU64::new(0),
        checksum: AtomicU64::new(0),
        body,
    };
    let window = Window {
        req: slot(base),
        // SAFETY: the backing holds two slots of `slot_bytes`.
        resp: slot(unsafe { base.add(slot_bytes) }),
    };
    let wp = WindowPtr(&raw const window);

    let responder = thread::spawn(move || {
        let w = wp.window();
        let mut staging = vec![0u8; payload];
        for seq in 0..rounds {
            wait_for(&w.req.publish, seq + 1);
            // Staging copy out of the window, then the compare fold: the same
            // per-pass fold discipline every arm pays.
            // SAFETY: the request slot holds `payload` bytes.
            unsafe { copy_out(&mut staging, w.req.body) };
            let expect = w.req.checksum.load(Ordering::Acquire);
            assert_eq!(
                u64::from(fnv1a32(&staging)),
                expect,
                "request corrupted"
            );
            w.req.consumed.store(seq + 1, Ordering::Release);
            // Staging copy into the window for the reply, then the produce
            // fold that stamps the reply's checksum (black_box keeps the two
            // folds over the unchanged buffer apart).
            // SAFETY: the response slot holds `payload` bytes.
            unsafe { copy_in(w.resp.body, &staging) };
            let stamped = fnv1a32(black_box(&staging));
            w.resp.checksum.store(u64::from(stamped), Ordering::Release);
            w.resp.publish.store(seq + 1, Ordering::Release);
            wait_for(&w.resp.consumed, seq + 1);
        }
    });

    let mut private = vec![0u8; payload];
    let mut echoed = vec![0u8; payload];
    let start = Instant::now();
    for seq in 0..rounds {
        // Generate into the private buffer, folding as the transport folds.
        let h = u64::from(pattern(seq, &mut private));
        // Staging copy into the window.
        // SAFETY: the request slot holds `payload` bytes.
        unsafe { copy_in(window.req.body, &private) };
        window.req.checksum.store(h, Ordering::Release);
        window.req.publish.store(seq + 1, Ordering::Release);
        wait_for(&window.req.consumed, seq + 1);
        // Response: staging copy out, compare the pattern privately.
        wait_for(&window.resp.publish, seq + 1);
        // SAFETY: the response slot holds `payload` bytes.
        unsafe { copy_out(&mut echoed, window.resp.body) };
        window.resp.consumed.store(seq + 1, Ordering::Release);
        assert_eq!(
            window.resp.checksum.load(Ordering::Acquire),
            h,
            "echo checksum mismatch"
        );
        // Compare fold over the echoed bytes: the same fold every arm pays
        // on every payload pass.
        assert_eq!(u64::from(fnv1a32(&echoed)), h, "echo corrupted");
    }
    let secs = start.elapsed().as_secs_f64();
    responder
        .join()
        .map_err(|_| io::Error::other("responder thread panicked"))?;
    drop(window_backing);

    let us_per_rt = secs / f64::from(count) * 1e6;
    Ok(format!("{secs:.6} {us_per_rt:.3} {payload} {count}"))
}
