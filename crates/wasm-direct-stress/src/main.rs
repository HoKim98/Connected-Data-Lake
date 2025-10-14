#[cfg(feature = "tracing")]
use std::time::Instant;
use std::{
    sync::{Arc, atomic},
    thread::park,
    time::Duration,
};

use clap::Parser;
use reqwest::{Client, Url};
use tokio::spawn;
#[cfg(feature = "tracing")]
use tracing::debug;

#[derive(Debug, Parser)]
struct Args {
    /// The number of worker threads.
    #[arg(long, value_name = "COUNT", default_value_t = 20)]
    num_workers: usize,

    /// Target address URL.
    #[arg(long, default_value = "http://127.0.0.1:9000")]
    url: Url,
}

#[::tokio::main]
async fn main() {
    // Parse arguments
    let Args { num_workers, url } = Args::parse();

    // Initialize TUI
    // ::color_eyre::install().unwrap();
    // let terminal = ::ratatui::init();

    // Create a client
    let client = Client::new();

    // Spawn workers
    let acc = Arc::new(atomic::AtomicU64::new(0));
    let count = Arc::new(atomic::AtomicU32::new(0));
    for id in 0..num_workers {
        let client = client.clone();
        let url = url.clone();
        let acc = acc.clone();
        let count = count.clone();
        spawn(async move {
            let mut timestamp = Instant::now();
            loop {
                #[cfg(feature = "tracing")]
                let instant = Instant::now();
                let _ = client.head(url.clone()).send().await;
                let elapsed = instant.elapsed();
                acc.fetch_add(elapsed.as_micros() as _, atomic::Ordering::Release);
                count.fetch_add(1, atomic::Ordering::Release);

                #[cfg(feature = "tracing")]
                {
                    debug!("[{id:02}] Complete: {elapsed:?}");
                    if id == 0 {
                        let duration = timestamp.elapsed();
                        if duration >= Duration::from_secs(1) {
                            timestamp = Instant::now();
                            let acc = acc.swap(0, atomic::Ordering::Release);
                            let count = count.swap(0, atomic::Ordering::Release);
                            let avg = Duration::from_micros(acc / count as u64);
                            println!("{count} IOPS ({avg:?})");
                        }
                    }
                }
            }
        });
    }
    park()
}
