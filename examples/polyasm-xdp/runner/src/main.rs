//! Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: polyasm-xdp-runner ETHERNET_FRAME")?;
    println!("{:?}", guest::filter(&std::fs::read(path)?));
    Ok(())
}
