//! Shared-window STAGING stream for the matched-verification throughput
//! comparison: the arm that pays the same two staging copies a pipe pays —
//! producer copies each chunk INTO a shared window slot, consumer copies it
//! OUT to a private buffer — but crosses no kernel boundary per chunk, so the
//! delta against the pipe isolates the kernel-crossing share and the delta
//! against the in-place transport isolates the copy share, at streaming
//! granularity. Verification discipline matches every other arm (and
//! exp-foldpipe exactly): each configured chunk is folded into a running
//! whole-stream checksum at the producer and re-folded at the consumer, which
//! verifies the published whole-stream fold at end of stream.
//!
//! Usage: exp-foldwindow --fold fnv|crc32c [--chunk-size 65536]
//!                       [--window-slots 256] < input
//! Build: cargo build -p wasm-direct-example-cxl-experiments --profile
//! production --bin exp-foldwindow
use std::{
    io::Read,
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[cfg(target_arch = "x86_64")]
fn crc32c_hw_available() -> bool {
    ::std::arch::is_x86_feature_detected!("sse4.2")
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_hw(h: u64, bytes: &[u8]) -> u64 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc = h;
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        crc = _mm_crc32_u64(crc, u64::from_le_bytes(c.try_into().unwrap()));
    }
    let mut crc32 = crc as u32;
    for &b in chunks.remainder() {
        crc32 = _mm_crc32_u8(crc32, b);
    }
    u64::from(crc32)
}

fn crc32c_sw(h: u64, bytes: &[u8]) -> u64 {
    let mut crc = h as u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    u64::from(crc)
}

fn crc32c(h: u64, bytes: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if crc32c_hw_available() {
        return unsafe { crc32c_hw(h, bytes) };
    }
    crc32c_sw(h, bytes)
}

#[derive(Copy, Clone)]
enum Fold {
    Fnv,
    Crc32c,
}
impl Fold {
    fn init(self) -> u64 {
        match self {
            Fold::Fnv => 0xCBF2_9CE4_8422_2325,
            Fold::Crc32c => 0xffff_ffff,
        }
    }

    fn fold(self, h: u64, bytes: &[u8]) -> u64 {
        match self {
            Fold::Fnv => fnv1a(h, bytes),
            Fold::Crc32c => crc32c(h, bytes),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Fnv => "fnv",
            Self::Crc32c => "crc32c",
        }
    }
}

#[derive(Copy, Clone)]
struct StreamResult {
    bytes: u64,
    fold: u64,
}

fn parse_run_tag(tag: &str) -> Option<u64> {
    if tag.is_empty()
        || tag.starts_with('+')
        || (tag.len() > 1 && tag.starts_with('0'))
        || !tag.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    tag.parse().ok().filter(|value| *value != 0)
}

fn emit_terminal(
    run_tag: u64,
    role: &str,
    direction: &str,
    fold_kind: Fold,
    result: StreamResult,
    window_bytes: u64,
) {
    eprintln!(
        "EPIPE_TERMINAL v=1 role={role} origin=window run_tag={run_tag} observed_bytes={} fold={} fold_value={} terminal=success transport=window endpoint={role} direction={direction} requested={window_bytes} effective={window_bytes} set_ok=true nodelay=na",
        result.bytes,
        fold_kind.as_str(),
        result.fold,
    );
}

fn die(msg: &str) -> ! {
    eprintln!("exp-foldwindow: {msg}");
    ::std::process::exit(2);
}

fn zeroed_bytes(len: usize, what: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        die(&format!("cannot allocate {len} bytes for {what}"));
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
unsafe impl Sync for Window {}
unsafe impl Send for Window {}

fn main() {
    let mut fold = None;
    let mut chunk: usize = 65536;
    let mut slots: u64 = 256;
    let mut run_tag: Option<u64> = None;
    let mut args = wasm_direct_example_base::arguments().into_iter().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--fold" => match args.next().as_deref() {
                Some("fnv") => fold = Some(Fold::Fnv),
                Some("crc32c") => fold = Some(Fold::Crc32c),
                _ => die("--fold must be fnv or crc32c"),
            },
            "--chunk-size" => {
                chunk = args.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                if chunk == 0 {
                    die("--chunk-size must be a positive integer");
                }
            }
            "--window-slots" => {
                slots = args.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                if slots == 0 {
                    die("--window-slots must be a positive integer");
                }
            }
            "--run-tag" => {
                run_tag = Some(
                    args.next()
                        .as_deref()
                        .and_then(parse_run_tag)
                        .unwrap_or_else(|| {
                            die("--run-tag takes a canonical nonzero u64")
                        }),
                );
            }
            other => die(&format!("unknown argument {other}")),
        }
    }
    let fold = fold.unwrap_or_else(|| die("--fold is required"));
    let run_tag = run_tag.unwrap_or_else(|| die("--run-tag is required"));

    let slots_usize = usize::try_from(slots)
        .unwrap_or_else(|_| die("--window-slots does not fit this platform"));
    let backing_len = chunk
        .checked_mul(slots_usize)
        .unwrap_or_else(|| die("chunk-size * window-slots overflows"));
    let window_bytes = u64::try_from(backing_len)
        .unwrap_or_else(|_| die("window byte count does not fit u64"));
    let mut backing =
        zeroed_bytes(backing_len, "shared window").into_boxed_slice();
    let mut lens = Vec::new();
    if lens.try_reserve_exact(slots_usize).is_err() {
        die("cannot allocate the per-slot length table");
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
        // and verify the whole-stream fold at end of stream.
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
                let slot = (tail % win.slots) as usize;
                let len = win.lens[slot].load(Ordering::Acquire) as usize;
                unsafe {
                    ::std::ptr::copy_nonoverlapping(
                        win.body.add(slot * win.chunk),
                        private.as_mut_ptr(),
                        len,
                    );
                }
                h = fold.fold(h, &private[..len]);
                bytes = bytes
                    .checked_add(len as u64)
                    .unwrap_or_else(|| die("consumer byte counter overflow"));
                tail = tail.wrapping_add(1);
                win.tail.store(tail, Ordering::Release);
            }
        });

        // Producer: read each chunk from stdin, fold it into the running
        // stream checksum, and copy it INTO the next window slot (the first
        // staging copy).
        let mut input = ::std::io::stdin().lock();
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
                    Err(e) => die(&format!("read: {e}")),
                }
            }
            if filled == 0 {
                break;
            }
            h = fold.fold(h, &buf[..filled]);
            bytes = bytes
                .checked_add(filled as u64)
                .unwrap_or_else(|| die("producer byte counter overflow"));
            while head.wrapping_sub(win.tail.load(Ordering::Acquire))
                >= win.slots
            {
                ::std::hint::spin_loop();
            }
            let slot = (head % win.slots) as usize;
            unsafe {
                ::std::ptr::copy_nonoverlapping(
                    buf.as_ptr(),
                    win.body.add(slot * win.chunk),
                    filled,
                );
            }
            win.lens[slot].store(filled as u64, Ordering::Release);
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
        run_tag,
        "producer",
        "send",
        fold,
        producer_result,
        window_bytes,
    );
    emit_terminal(
        run_tag,
        "consumer",
        "receive",
        fold,
        consumer_result,
        window_bytes,
    );
}

#[cfg(test)]
mod tests {
    use crate::parse_run_tag;

    #[test]
    fn run_tag_is_canonical_and_nonzero() {
        assert_eq!(parse_run_tag("1"), Some(1));
        assert_eq!(parse_run_tag(&u64::MAX.to_string()), Some(u64::MAX));
        for rejected in ["", "0", "01", "+1", "-1", "1 ", "x"] {
            assert_eq!(parse_run_tag(rejected), None, "{rejected:?}");
        }
    }
}
