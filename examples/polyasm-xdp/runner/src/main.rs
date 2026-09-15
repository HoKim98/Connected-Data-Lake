use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(env = "EXAMPLE_ETHERNET_FRAME")]
    frame: Option<std::path::PathBuf>,
}
// Execute the guest function with native Rust inputs.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = match Args::parse().frame {
        Some(path) => std::fs::read(path)?,
        None => {
            let mut frame = vec![0; 14];
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            frame
        }
    };
    println!("{:?}", guest::filter(&bytes));
    Ok(())
}
