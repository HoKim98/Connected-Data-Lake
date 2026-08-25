use std::io::Read;

fn run() -> Result<(), String> {
    let mut arguments = ::std::env::args();
    let _program = arguments.next();
    if arguments.next().is_some() {
        return Err("usage: analyze < raw.csv".to_owned());
    }
    let mut input = String::new();
    ::std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("failed to read standard input: {error}"))?;
    let records = ::native_s3_bandwidth_experiment::parse_raw_csv(&input)?;
    let output = ::native_s3_bandwidth_experiment::summary_csv(&records)?;
    print!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("analyze: {error}");
        ::std::process::exit(2);
    }
}
