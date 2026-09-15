use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(default_value_t = 0, env = "EXAMPLE_COUNTER")]
    initial: u64,
}
// Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let counter = std::sync::atomic::AtomicU64::new(Args::parse().initial);
    println!("{}", guest::increment(&counter));
    Ok(())
}
