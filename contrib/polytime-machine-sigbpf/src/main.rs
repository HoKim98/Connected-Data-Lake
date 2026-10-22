use polytime_machine_sigbpf::{Options, Rule, SigBpfImage, admit};
use std::{env, fs, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args().collect();
    if matches!(
        args.get(1).map(String::as_str),
        Some("rtl-hold" | "rtl-paired")
    ) {
        return rtl(&args);
    }
    if args.len() != 3 && args.len() != 4 {
        eprintln!(
            "usage: sigbpf <hold|paired> <raw-ebpf-image> [adapted-scalar-output]"
        );
        return ExitCode::from(64);
    }
    let rule = match args[1].as_str() {
        "hold" => Rule::hold(),
        "paired" => Rule::paired(),
        _ => {
            eprintln!("signal relation: hold or paired");
            return ExitCode::from(64);
        }
    };
    let image = match fs::read(&args[2]) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(64);
        }
    };
    let outcome = if args.len() == 4 {
        match SigBpfImage::from_scalar_body(
            &image,
            vec![rule],
            Options::default(),
        ) {
            Ok(image) => {
                if let Err(error) = fs::write(&args[3], image.bytes()) {
                    eprintln!("{error}");
                    return ExitCode::from(64);
                }
                image.outcome()
            }
            Err(outcome) => outcome,
        }
    } else {
        admit(&image, &[rule], Options::default())
    };
    println!(
        "status={} instruction={} rule={} nodes={} paths={} steps={} arguments={:?} output={}",
        outcome.status,
        outcome.instruction,
        outcome.rule,
        outcome.nodes,
        outcome.paths,
        outcome.steps,
        outcome.arguments,
        outcome.output
    );
    ExitCode::from(u8::try_from(outcome.status).unwrap_or(64))
}

fn rtl(args: &[String]) -> ExitCode {
    use polytime_machine_sigbpf::rtl::{Mapping, admit};
    if args.len() != 5 && args.len() != 6 {
        eprintln!(
            "usage: sigbpf <rtl-hold|rtl-paired> <emitted-verilog> <cycles> <rtl|logic|xc7> [record]"
        );
        return ExitCode::from(64);
    }
    let Ok(cycles) = args[3].parse() else {
        return ExitCode::from(64);
    };
    let mapping = match args[4].as_str() {
        "rtl" => Mapping::Rtl,
        "logic" => Mapping::Logic,
        "xc7" => Mapping::Xilinx7,
        _ => return ExitCode::from(64),
    };
    let record = if let Some(record) = args.get(5) {
        let Ok(record) = record.parse() else {
            return ExitCode::from(64);
        };
        record
    } else {
        0
    };
    let image = match fs::read(&args[2]) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(64);
        }
    };
    let rule = if args[1] == "rtl-paired" {
        Rule::paired()
    } else {
        Rule::hold()
    };
    match admit(&image, record, &[rule], cycles, mapping) {
        Ok(outcome) => {
            print!("{}", outcome.log);
            if let Some(counterexample) = outcome.counterexample {
                println!("counterexample={counterexample}");
            }
            println!(
                "status={} cycles={} scope=reset_scalar_invocation mapping={}",
                outcome.status, outcome.cycles, args[4]
            );
            ExitCode::from(u8::try_from(outcome.status).unwrap_or(64))
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(64)
        }
    }
}
