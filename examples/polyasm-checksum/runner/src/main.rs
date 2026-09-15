//! Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "hello-world".into());
    println!("{}", guest::checksum(bytes.as_bytes()));
    Ok(())
}
