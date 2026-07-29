use std::io::{Read, Write};

use clap::Parser;
use wasm_direct_scenario_log_filter_pipe::LineFilter;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 1 << 20)]
    chunk_size: usize,

    pattern: String,
}

fn main() -> std::io::Result<()> {
    // parse command-line arguments
    let Args {
        chunk_size,
        pattern,
    } = Args::parse();

    // filter stdin into stdout
    let mut filter = LineFilter::new(&pattern);
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut buf = vec![0u8; chunk_size.max(1)];
    let mut out = Vec::with_capacity(chunk_size.max(1));
    loop {
        let read = stdin.read(&mut buf)?;
        if read == 0 {
            break;
        }
        out.clear();
        filter.feed(&buf[..read], &mut out);
        stdout.write_all(&out)?;
    }
    out.clear();
    filter.finish(&mut out);
    stdout.write_all(&out)?;
    stdout.flush()
}
