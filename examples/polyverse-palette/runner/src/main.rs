//! Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let x: f32 = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "0.5".into())
        .parse()?;
    let color = guest::polyasm_entry(x);
    println!(
        "{} {} {} {}",
        color.red, color.green, color.blue, color.alpha
    );
    Ok(())
}
