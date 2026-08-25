fn main() {
    let mut arguments = ::std::env::args();
    let _program = arguments.next();
    if arguments.next().is_some() {
        eprintln!("usage: runsheet");
        ::std::process::exit(2);
    }
    print!("{}", ::native_s3_bandwidth_experiment::runsheet_csv());
}
