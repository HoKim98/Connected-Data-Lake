use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(default_value_t = 0.5, env = "EXAMPLE_X")]
    x: f32,
}
// Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let x = Args::parse().x;
    let color = guest::polyasm_entry(x);
    println!(
        "{} {} {} {}",
        color.red, color.green, color.blue, color.alpha
    );
    Ok(())
}
