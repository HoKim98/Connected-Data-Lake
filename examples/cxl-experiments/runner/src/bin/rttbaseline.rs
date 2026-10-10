//! Copy-based round-trip baseline for the request-response latency
//! comparison, under matched integrity folds: every arm of the comparison pays
//! the same four byte-serial FNV-1a fold passes per round trip (requester:
//! generate-fold and compare-fold; responder: compare-fold and produce-fold),
//! so the arms differ only in how the payload crosses: here, a UNIX socketpair
//! copying user->kernel->user in each direction (the copies an in-place
//! handoff removes). The main thread writes the request and reads the echo; a
//! second thread echoes. Writes the mean per-round-trip latency in
//! microseconds.
//!
//! Usage: exp-rttbaseline <payload_bytes> <count> [--output PATH]
//! Output: "<seconds> <us_per_roundtrip> <payload> <count>"
use std::{
    hint::black_box,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
    thread,
    time::Instant,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{emit, execute, fnv1a32, pattern};

/// Round trips one payload through a UNIX socketpair.
#[derive(Parser)]
#[command(about = "Measure the copy-based socketpair round-trip latency")]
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
        let (mut a, mut b) = UnixStream::pair()?;

        // Echo responder: read `payload` bytes, pay the compare fold, write
        // them back, and pay the produce fold a checksum-stamping responder
        // pays (black_box keeps the two folds over the unchanged buffer
        // apart).
        let echoer = thread::spawn(move || {
            let mut buf = vec![0u8; payload];
            for _ in 0..count {
                if b.read_exact(&mut buf).is_err() {
                    break;
                }
                black_box(fnv1a32(&buf));
                black_box(fnv1a32(black_box(&buf)));
                if b.write_all(&buf).is_err() {
                    break;
                }
            }
        });

        let mut req = vec![0u8; payload];
        let mut echo = vec![0u8; payload];
        let start = Instant::now();
        for seq in 0..u64::from(count) {
            // Generate the request, folding as the transport folds on
            // generate.
            let h = pattern(seq, &mut req);
            a.write_all(&req)?;
            a.read_exact(&mut echo)?;
            // Compare fold over the echoed bytes: the same fold every arm
            // pays on every payload pass.
            assert_eq!(fnv1a32(&echo), h, "round-trip mismatch");
        }
        let secs = start.elapsed().as_secs_f64();
        drop(a);
        echoer
            .join()
            .map_err(|_| io::Error::other("echo thread panicked"))?;

        let us_per_rt = secs / f64::from(count) * 1e6;
        emit(
            path.as_deref(),
            format_args!("{secs:.6} {us_per_rt:.3} {payload} {count}"),
        )
    })
}
