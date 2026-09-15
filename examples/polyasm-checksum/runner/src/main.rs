use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(default_value = "hello-world", env = "EXAMPLE_TEXT")]
    text: String,
}
// Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = Args::parse().text;
    println!("{}", guest::checksum(bytes.as_bytes()));
    Ok(())
}
