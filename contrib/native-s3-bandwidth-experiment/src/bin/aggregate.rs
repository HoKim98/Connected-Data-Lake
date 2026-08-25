use std::io::Read;

fn run() -> Result<(), String> {
    let mut arguments = ::std::env::args();
    let _program = arguments.next();
    if arguments.next().is_some() {
        return Err("usage: aggregate < warp-analysis.csv".to_owned());
    }
    let mut input = String::new();
    ::std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("failed to read standard input: {error}"))?;
    let output = ::native_s3_bandwidth_experiment::aggregate_csv_line(&input)?;
    print!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("aggregate: {error}");
        ::std::process::exit(2);
    }
}
