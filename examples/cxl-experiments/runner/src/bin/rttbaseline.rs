//! Copy-based round-trip baseline for the request-response latency comparison,
//! under MATCHED VERIFICATION: every arm of the comparison pays the same four
//! byte-serial FNV-1a fold passes per round trip (requester: generate-fold and
//! verify-fold; responder: verify-fold and produce-fold), so the arms differ
//! only in how the payload crosses — here, a UNIX socketpair copying
//! user->kernel->user in each direction (the copies an in-place handoff
//! removes). The main thread writes the request and reads the echo; a second
//! thread echoes. Prints the mean per-round-trip latency in microseconds.
//!
//! Usage: exp-rttbaseline <payload_bytes> <count>
//! Build: cargo build -p wasm-direct-example-cxl-experiments --profile
//! production --bin exp-rttbaseline
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    thread,
    time::Instant,
};

/// The transport's integrity fold: byte-serial FNV-1a over the payload.
fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn main() {
    use wasm_direct_example_base::clap::Parser;
    #[derive(Parser)]
    struct Args {
        #[arg(default_value_t = 256)]
        payload: usize,
        #[arg(default_value_t = 2000)]
        count: u64,
    }
    let Args { payload, count } = Args::parse();

    let (mut a, mut b) = UnixStream::pair().expect("socketpair");

    // Echo responder: read `payload` bytes, pay the verification fold, write
    // them back, and pay the produce fold that a checksum-stamping responder
    // pays (black_box keeps the two folds over the unchanged buffer from
    // being merged by the compiler).
    let echoer = thread::spawn(move || {
        let mut buf = vec![0u8; payload];
        for _ in 0..count {
            if b.read_exact(&mut buf).is_err() {
                break;
            }
            let verified = fnv1a32(&buf);
            let stamped = fnv1a32(::std::hint::black_box(&buf));
            assert_eq!(verified, stamped, "echo buffer changed underfoot");
            if b.write_all(&buf).is_err() {
                break;
            }
        }
    });

    let mut req = vec![0u8; payload];
    let mut echo = vec![0u8; payload];
    let start = Instant::now();
    for seq in 0..count {
        // Generate the request, folding as the transport folds on generate.
        let mut h: u32 = 0x811c_9dc5;
        for (i, x) in req.iter_mut().enumerate() {
            let v = (seq.wrapping_add(i as u64) & 0xff) as u8;
            *x = v;
            h ^= u32::from(v);
            h = h.wrapping_mul(0x0100_0193);
        }
        a.write_all(&req).expect("write");
        a.read_exact(&mut echo).expect("read");
        // Verification fold over the echoed bytes — the same fold every arm
        // pays on every payload pass.
        assert_eq!(fnv1a32(&echo), h, "round-trip mismatch");
    }
    let secs = start.elapsed().as_secs_f64();
    drop(a);
    echoer.join().ok();

    let us_per_rt = secs / count as f64 * 1e6;
    // seconds  us_per_roundtrip  payload  count
    println!("{secs:.6} {us_per_rt:.3} {payload} {count}");
}
