//! Shared-window STAGING stream for the matched-fold throughput
//! comparison: the arm that pays the same two staging copies a pipe pays —
//! producer copies each chunk INTO a shared window slot, consumer copies it
//! OUT to a private buffer — but crosses zero kernel boundaries per chunk, so
//! the delta against the pipe isolates the kernel-crossing share and the delta
//! against the in-place transport isolates the copy share, at streaming
//! granularity. The fold discipline matches every other arm (and
//! exp-foldpipe exactly): each configured chunk is folded into a running
//! whole-stream checksum at the producer and re-folded at the consumer, which
//! compares the published whole-stream fold at end of stream.
//!
//! Usage: exp-foldwindow --fold fnv|crc32c --run-tag U64 [--chunk-size 65536]
//!                       [--window-slots 256] [--output PATH] < input
//! Build: cargo build -p wasm-direct-example-cxl-experiments --profile
//! production --bin exp-foldwindow
use std::{
    io::{self, Read},
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
    ptr,
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, die, emit, run_tag};

#[derive(Copy, Clone)]
struct StreamResult {
    bytes: u64,
    fold: u64,
}

/// Appends the terminal record of one window side to the file `records`
/// names, or logs it when `records` is absent.
fn emit_terminal(
    records: Option<&Path>,
    run_tag: u64,
    role: &str,
    direction: &str,
    fold_kind: Fold,
    result: StreamResult,
    window_bytes: u64,
) {
    emit(
        records,
        format_args!(
            "EPIPE_TERMINAL v=1 role={role} origin=window run_tag={run_tag} observed_bytes={} fold={fold_kind} fold_value={} terminal=success transport=window endpoint={role} direction={direction} requested={window_bytes} effective={window_bytes} set_ok=true nodelay=na",
            result.bytes,
            result.fold,
        ),
    )
    .unwrap_or_else(|error| die(format_args!("write terminal record: {error}")));
}

fn zeroed_bytes(len: usize, what: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        die(format_args!("allocate {len} bytes for {what}"));
    }
    bytes.resize(len, 0);
    bytes
}

/// One shared window of `slots` chunk-sized slots plus a per-slot length
/// table, shared between the producing and consuming thread; head/tail
/// cursors carry publication (release) and consumption (release) exactly as
/// the transport's ring does. `final_fold` publishes the producer's
/// whole-stream fold at end of stream.
struct Window {
    head: AtomicU64,
    tail: AtomicU64,
    final_fold: AtomicU64,
    done: AtomicU64,
    lens: Vec<AtomicU64>,
    body: *mut u8,
    chunk: usize,
    slots: u64,
}
// SAFETY: the threads reach the body through the head and tail cursors
// alone, which hand each slot to one side at a time.
unsafe impl Sync for Window {}
// SAFETY: as for `Sync`.
unsafe impl Send for Window {}

/// Answers the window slot of message `cursor`.
fn slot_index(cursor: u64, slots: u64) -> usize {
    usize::try_from(cursor % slots).unwrap_or_default()
}

/// The staging-window stream between two threads of one process.
#[derive(Parser)]
#[command(about = "Fold a stream through a shared staging window")]
struct Arguments {
    /// Payload fold.
    #[arg(long, value_enum)]
    fold: Fold,
    /// Payload bytes per window slot.
    #[arg(long, default_value = "65536")]
    chunk_size: NonZeroUsize,
    /// Slots in the shared window.
    #[arg(long, default_value = "256")]
    window_slots: NonZeroU64,
    /// Canonical nonzero run tag the terminal records carry.
    #[arg(long, value_parser = run_tag)]
    run_tag: u64,
    /// File the terminal records append to; the log when unset.
    #[arg(long)]
    output: Option<PathBuf>,

    /// The log level and export of every event the tool records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() {
    let Arguments {
        fold,
        chunk_size,
        window_slots,
        run_tag,
        output: records,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    let chunk = chunk_size.get();
    let slots = window_slots.get();

    let slots_usize = usize::try_from(slots).unwrap_or_else(|_| {
        die("--window-slots exceeds this platform's usize")
    });
    let backing_len = chunk
        .checked_mul(slots_usize)
        .unwrap_or_else(|| die("chunk-size * window-slots overflows"));
    let window_bytes = u64::try_from(backing_len)
        .unwrap_or_else(|_| die("window byte count exceeds u64"));
    let mut backing =
        zeroed_bytes(backing_len, "shared window").into_boxed_slice();
    let mut lens = Vec::new();
    if lens.try_reserve_exact(slots_usize).is_err() {
        die("allocate the per-slot length table");
    }
    lens.extend((0..slots).map(|_| AtomicU64::new(0)));
    let win = Window {
        head: AtomicU64::new(0),
        tail: AtomicU64::new(0),
        final_fold: AtomicU64::new(0),
        done: AtomicU64::new(0),
        lens,
        body: backing.as_mut_ptr(),
        chunk,
        slots,
    };

    let win = &win; // whole-struct borrow so the closure captures &Window
    let (producer_result, consumer_result) = thread::scope(|s| {
        // Consumer: copy each published slot OUT to a private buffer (the
        // second staging copy), fold it into the running stream checksum,
        // and compare the whole-stream fold at end of stream.
        let consumer = s.spawn(move || {
            let win: &Window = win;
            let mut private = zeroed_bytes(win.chunk, "consumer chunk");
            let mut h = fold.init();
            let mut tail = 0u64;
            let mut bytes = 0u64;
            loop {
                while win.head.load(Ordering::Acquire) == tail {
                    if win.done.load(Ordering::Acquire) == 1
                        && win.head.load(Ordering::Acquire) == tail
                    {
                        let expect = win.final_fold.load(Ordering::Acquire);
                        if h != expect {
                            die("whole-stream fold mismatch at end of stream");
                        }
                        return StreamResult { bytes, fold: h };
                    }
                    ::std::hint::spin_loop();
                }
                let slot = slot_index(tail, win.slots);
                let len = win.lens[slot].load(Ordering::Acquire);
                let len = usize::try_from(len).unwrap_or_default();
                // SAFETY: the producer published `len` bytes into `slot`, and
                // the slot stays untouched until `tail` advances past it.
                unsafe {
                    ptr::copy_nonoverlapping(
                        win.body.add(slot * win.chunk),
                        private.as_mut_ptr(),
                        len,
                    );
                }
                h = fold.fold(h, &private[..len]);
                bytes = bytes
                    .checked_add(u64::try_from(len).unwrap_or_default())
                    .unwrap_or_else(|| die("consumer byte counter overflow"));
                tail = tail.wrapping_add(1);
                win.tail.store(tail, Ordering::Release);
            }
        });

        // Producer: read each chunk from stdin, fold it into the running
        // stream checksum, and copy it INTO the next window slot (the first
        // staging copy).
        let mut input = io::stdin().lock();
        let mut buf = zeroed_bytes(win.chunk, "producer chunk");
        let mut h = fold.init();
        let mut head = 0u64;
        let mut bytes = 0u64;
        loop {
            let mut filled = 0usize;
            while filled < win.chunk {
                match input.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => die(format_args!("read: {e}")),
                }
            }
            if filled == 0 {
                break;
            }
            h = fold.fold(h, &buf[..filled]);
            let filled_bytes = u64::try_from(filled).unwrap_or_default();
            bytes = bytes
                .checked_add(filled_bytes)
                .unwrap_or_else(|| die("producer byte counter overflow"));
            while head.wrapping_sub(win.tail.load(Ordering::Acquire))
                >= win.slots
            {
                ::std::hint::spin_loop();
            }
            let slot = slot_index(head, win.slots);
            // SAFETY: the consumer released `slot` when `tail` advanced past
            // it, and `filled` stays within one chunk.
            unsafe {
                ptr::copy_nonoverlapping(
                    buf.as_ptr(),
                    win.body.add(slot * win.chunk),
                    filled,
                );
            }
            win.lens[slot].store(filled_bytes, Ordering::Release);
            head = head.wrapping_add(1);
            win.head.store(head, Ordering::Release);
        }
        win.final_fold.store(h, Ordering::Release);
        win.done.store(1, Ordering::Release);
        let consumer_result = consumer
            .join()
            .unwrap_or_else(|_| die("consumer thread panicked"));
        (StreamResult { bytes, fold: h }, consumer_result)
    });
    emit_terminal(
        records.as_deref(),
        run_tag,
        "producer",
        "send",
        fold,
        producer_result,
        window_bytes,
    );
    emit_terminal(
        records.as_deref(),
        run_tag,
        "consumer",
        "receive",
        fold,
        consumer_result,
        window_bytes,
    );
}
