//! Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let counter = std::sync::atomic::AtomicU64::new(0);
    println!("{}", guest::increment(&counter));
    Ok(())
}
