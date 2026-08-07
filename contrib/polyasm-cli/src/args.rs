use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use polyasm_compiler::BuiltinCost;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Language {
    C,
    Cpp,
    Rust,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    #[default]
    Auto,
    Ebpf,
    Interpreter,
    Wasm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Compile {
        input: String,
        language: Language,
        output: String,
        release: bool,
    },
    Disassemble {
        input: String,
    },
    Emit {
        input: String,
        output: String,
        target: String,
    },
    Help,
    Hello {
        output: String,
    },
    Inspect {
        input: String,
    },
    Plan {
        cost: BuiltinCost,
        input: String,
    },
    RecoverRust {
        input: String,
        output: Option<String>,
    },
    RecoverSource {
        input: String,
        output: Option<String>,
    },
    Run {
        args: Vec<String>,
        cost: BuiltinCost,
        engine: Engine,
        input: String,
    },
    TargetSpec,
    Validate {
        input: String,
    },
    Version,
}

macro_rules! compile_command {
    ($arguments:expr, $language:ident) => {
        parse_compile($arguments, Language::$language)
    };
}

macro_rules! single_input {
    ($arguments:expr, $variant:ident, $name:literal) => {
        Ok(Command::$variant {
            input: one_path($arguments, $name)?,
        })
    };
}

macro_rules! cost_option {
    ($argument:expr, $arguments:expr, $cost:expr) => {{
        if matches!($argument.as_str(), "--cost" | "--cost-equation") {
            $cost = parse_cost(&$arguments.value($argument.as_str())?)?;
            true
        } else if let Some(name) = $argument
            .strip_prefix("--cost=")
            .or_else(|| $argument.strip_prefix("--cost-equation="))
        {
            $cost = parse_cost(name)?;
            true
        } else {
            false
        }
    }};
}

pub fn parse<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let _program = args.next();
    let Some(command) = args.next() else {
        return Ok(Command::Help);
    };
    let rest = args.collect::<Vec<_>>();

    match command.as_str() {
        "--help" | "-h" | "help" => no_arguments(rest, Command::Help),
        "--version" | "-V" | "version" => no_arguments(rest, Command::Version),
        "compile-c" => compile_command!(rest, C),
        "compile-cpp" => compile_command!(rest, Cpp),
        "compile-rust" | "rustc" => compile_command!(rest, Rust),
        "disassemble" => single_input!(rest, Disassemble, "disassemble"),
        "emit" => parse_emit(rest),
        "hello" => parse_hello(rest),
        "inspect" => single_input!(rest, Inspect, "inspect"),
        "plan" => parse_plan(rest),
        "recover-rust" => parse_recover(rest, true),
        "recover-source" => parse_recover(rest, false),
        "run" => parse_run(rest, None),
        "target-spec" => no_arguments(rest, Command::TargetSpec),
        "validate" => single_input!(rest, Validate, "validate"),
        _ if extension(&command) == Some(crate::BYTECODE_EXTENSION) => {
            parse_run(rest, Some(command))
        }
        _ => Err(format!("unknown subcommand: {command}")),
    }
}

fn no_arguments(
    args: Vec<String>,
    command: Command,
) -> Result<Command, String> {
    if args.is_empty() {
        Ok(command)
    } else {
        Err("command accepts no arguments".into())
    }
}

fn one_path(args: Vec<String>, command: &str) -> Result<String, String> {
    match args.as_slice() {
        [path] => Ok(path.clone()),
        _ => Err(format!("{command} expects exactly one input")),
    }
}

fn parse_compile(
    args: Vec<String>,
    language: Language,
) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut input = None;
    let mut output = None;
    let mut release = false;

    while let Some(arg) = args.next()? {
        match arg.as_str() {
            "--release" | "-O" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz" => {
                release = true
            }
            "-O0" => release = false,
            "--target" => validate_target(&args.value("--target")?)?,
            "-o" | "--output" => {
                output = Some(args.value("--output")?);
            }
            value if value.starts_with("--target=") => {
                validate_target(&value["--target=".len()..])?;
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown compile option: {value}"));
            }
            _ if input.is_none() => input = Some(arg),
            _ => return Err("compile accepts one input file".into()),
        }
    }

    let input = input.ok_or_else(|| "compile requires an input".to_owned())?;
    let output = output
        .unwrap_or_else(|| with_extension(&input, crate::BYTECODE_EXTENSION));
    Ok(Command::Compile {
        input,
        language,
        output,
        release,
    })
}

fn parse_emit(args: Vec<String>) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut input = None;
    let mut output = None;
    let mut target = None;

    while let Some(arg) = args.next()? {
        match arg.as_str() {
            "-o" | "--output" => {
                output = Some(args.value("--output")?);
            }
            "--target" => target = Some(args.value("--target")?),
            value if value.starts_with("--target=") => {
                target = Some(value["--target=".len()..].to_owned());
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown emit option: {value}"));
            }
            _ if input.is_none() => input = Some(arg),
            _ => return Err("emit accepts one input file".into()),
        }
    }

    let input = input.ok_or_else(|| "emit requires an input".to_owned())?;
    let target = target.ok_or_else(|| "emit requires --target".to_owned())?;
    let output = output
        .unwrap_or_else(|| with_extension(&input, target_extension(&target)));
    Ok(Command::Emit {
        input,
        output,
        target,
    })
}

fn parse_hello(args: Vec<String>) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut output = None;
    while let Some(arg) = args.next()? {
        match arg.as_str() {
            "-o" | "--output" => {
                output = Some(args.value("--output")?);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown hello option: {value}"));
            }
            _ => return Err("hello accepts no positional arguments".into()),
        }
    }
    Ok(Command::Hello {
        output: output.unwrap_or_else(|| String::from("hello.poly")),
    })
}

fn parse_plan(args: Vec<String>) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut cost = BuiltinCost::default();
    let mut input = None;

    while let Some(arg) = args.next()? {
        if cost_option!(arg, args, cost) {
            continue;
        }
        match arg.as_str() {
            value if value.starts_with('-') => {
                return Err(format!("unknown plan option: {value}"));
            }
            _ if input.is_none() => input = Some(arg),
            _ => return Err("plan accepts one input file".into()),
        }
    }

    Ok(Command::Plan {
        cost,
        input: input.ok_or_else(|| "plan requires an input".to_owned())?,
    })
}

fn parse_cost(name: &str) -> Result<BuiltinCost, String> {
    BuiltinCost::from_name(name).ok_or_else(|| {
        let expected = BuiltinCost::NAMES.join(" or ");
        format!("unsupported cost equation: {name}; expected {expected}",)
    })
}

fn parse_recover(args: Vec<String>, rust: bool) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut input = None;
    let mut output = None;

    while let Some(arg) = args.next()? {
        match arg.as_str() {
            "-o" | "--output" => {
                output = Some(args.value("--output")?);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown recover option: {value}"));
            }
            _ if input.is_none() => input = Some(arg),
            _ => return Err("recover accepts one input file".into()),
        }
    }

    let input = input.ok_or_else(|| "recover requires an input".to_owned())?;
    Ok(if rust {
        Command::RecoverRust { input, output }
    } else {
        Command::RecoverSource { input, output }
    })
}

fn parse_run(
    args: Vec<String>,
    direct_input: Option<String>,
) -> Result<Command, String> {
    let mut args = Arguments::new(args);
    let mut cost = BuiltinCost::default();
    let mut engine = None;
    let mut input = direct_input;
    let mut values = Vec::new();
    let mut positional = false;

    while let Some(arg) = args.next()? {
        if !positional && cost_option!(arg, args, cost) {
            continue;
        }
        if !positional && parse_engine_option(&arg, &mut args, &mut engine)? {
            continue;
        }
        match arg.as_str() {
            "--" if !positional => positional = true,
            "--interpreter" if !positional => {
                select_engine(&mut engine, Engine::Interpreter)?;
            }
            value if input.is_none() && !positional => {
                input = Some(value.to_owned());
            }
            value => values.push(value.to_owned()),
        }
    }

    Ok(Command::Run {
        args: values,
        cost,
        engine: engine.unwrap_or_default(),
        input: input.ok_or_else(|| "run requires an input".to_owned())?,
    })
}

fn parse_engine_option(
    argument: &str,
    arguments: &mut Arguments,
    selected: &mut Option<Engine>,
) -> Result<bool, String> {
    let name = if argument == "--engine" {
        Some(arguments.value("--engine")?)
    } else {
        argument.strip_prefix("--engine=").map(ToOwned::to_owned)
    };
    let Some(name) = name else {
        return Ok(false);
    };
    let engine = match name.as_str() {
        "auto" => Engine::Auto,
        "ebpf" => Engine::Ebpf,
        "interpreter" => Engine::Interpreter,
        "wasm" => Engine::Wasm,
        _ => {
            return Err(format!(
                "unsupported execution engine: {name}; expected auto, ebpf, interpreter, or wasm"
            ));
        }
    };
    select_engine(selected, engine)?;
    Ok(true)
}

fn select_engine(
    selected: &mut Option<Engine>,
    engine: Engine,
) -> Result<(), String> {
    if selected.is_some_and(|selected| selected != engine) {
        Err("conflicting run engine options".into())
    } else {
        *selected = Some(engine);
        Ok(())
    }
}

fn validate_target(target: &str) -> Result<(), String> {
    if target == crate::RUST_TARGET {
        Ok(())
    } else {
        Err(format!("unsupported Rust target: {target}"))
    }
}

fn target_extension(target: &str) -> &str {
    macro_rules! extensions {
        ($target:expr; $($name:literal => $extension:literal),+ $(,)?) => {
            match $target {
                $($name => $extension,)+
                target if target.starts_with("native:") => "bin",
                target if target.starts_with("verilog:") => "v",
                target => target,
            }
        };
    }

    extensions!(target;
        "cuda" => "ll",
        "cxl" => "wasm",
        "dpa" => "c",
        "ebpf" => "bpf",
        "llvm-bridge" => "ll",
        "p4" => "p4",
        "ptx" => "ptx",
        "rust" => "rs",
        "wasm" => "wasm",
        "xdp" => "bpf",
    )
}

struct Arguments {
    args: alloc::vec::IntoIter<String>,
}

impl Arguments {
    fn new(args: Vec<String>) -> Self {
        Self {
            args: args.into_iter(),
        }
    }

    fn next(&mut self) -> Result<Option<String>, String> {
        Ok(self.args.next())
    }

    fn value(&mut self, option: &str) -> Result<String, String> {
        self.next()?
            .ok_or_else(|| format!("{option} requires a value"))
    }
}

fn extension(path: &str) -> Option<&str> {
    let name = path.rsplit(['/', '\\']).next()?;
    name.rsplit_once('.').map(|(_, extension)| extension)
}

fn with_extension(path: &str, extension: &str) -> String {
    let split = path.rfind(['/', '\\']).map_or(0, |index| index + 1);
    let stem = path[split..]
        .rfind('.')
        .map_or(path.len(), |index| split + index);
    format!("{}.{extension}", &path[..stem])
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().copied().map(String::from).collect()
    }

    #[test]
    fn compile_rust_target() {
        let command = parse(args(&[
            "polytime",
            "rustc",
            &format!("--target={}", crate::RUST_TARGET),
            "input.rs",
            "-o",
            "output.poly",
        ]))
        .unwrap();
        assert_eq!(
            command,
            Command::Compile {
                input: "input.rs".into(),
                language: Language::Rust,
                output: "output.poly".into(),
                release: false,
            }
        );
    }

    #[test]
    fn emit_uses_target_specific_extension() {
        let command = parse(args(&[
            "polytime",
            "emit",
            "input.poly",
            "--target",
            "verilog:board-a",
        ]))
        .unwrap();
        assert_eq!(
            command,
            Command::Emit {
                input: "input.poly".into(),
                output: "input.v".into(),
                target: "verilog:board-a".into(),
            }
        );

        let command = parse(args(&[
            "polytime",
            "emit",
            "input.poly",
            "--target",
            "cuda",
        ]))
        .unwrap();
        assert!(matches!(
            command,
            Command::Emit { output, .. } if output == "input.ll"
        ));
    }

    #[test]
    fn hello_uses_a_poly_output() {
        assert_eq!(
            parse(args(&["polytime", "hello"])).unwrap(),
            Command::Hello {
                output: "hello.poly".into(),
            }
        );
        assert_eq!(
            parse(args(&[
                "polytime",
                "hello",
                "--output",
                "target/hello.poly",
            ]))
            .unwrap(),
            Command::Hello {
                output: "target/hello.poly".into(),
            }
        );
    }

    #[test]
    fn direct_run_arguments_preserve_scalar_text() {
        let command =
            parse(args(&["polytime", "sum.poly", "4", "5.25"])).unwrap();
        assert_eq!(
            command,
            Command::Run {
                args: vec!["4".into(), "5.25".into()],
                cost: BuiltinCost::PaperIndis2026,
                engine: Engine::Auto,
                input: "sum.poly".into(),
            }
        );
    }

    #[test]
    fn run_interpreter_and_arguments() {
        let command = parse(args(&[
            "polytime",
            "run",
            "sum.poly",
            "--interpreter",
            "--",
            "4",
            "5",
        ]))
        .unwrap();
        assert_eq!(
            command,
            Command::Run {
                args: vec!["4".into(), "5".into()],
                cost: BuiltinCost::PaperIndis2026,
                engine: Engine::Interpreter,
                input: "sum.poly".into(),
            }
        );
    }

    #[test]
    fn run_selects_internal_wasm_engine() {
        assert_eq!(
            parse(args(&[
                "polytime", "run", "--engine", "wasm", "sum.poly", "--", "4",
                "5",
            ]))
            .unwrap(),
            Command::Run {
                args: vec!["4".into(), "5".into()],
                cost: BuiltinCost::PaperIndis2026,
                engine: Engine::Wasm,
                input: "sum.poly".into(),
            }
        );
        assert!(matches!(
            parse(args(&["polytime", "sum.poly", "--engine=wasm", "4", "5",])),
            Ok(Command::Run {
                engine: Engine::Wasm,
                ..
            })
        ));
    }

    #[test]
    fn run_selects_user_space_ebpf_engine() {
        assert!(matches!(
            parse(args(&["polytime", "hello.poly", "--engine=ebpf"])),
            Ok(Command::Run {
                engine: Engine::Ebpf,
                ..
            })
        ));
    }

    #[test]
    fn run_rejects_invalid_or_conflicting_engines() {
        assert!(
            parse(args(&[
                "polytime", "run", "sum.poly", "--engine", "external",
            ]))
            .is_err()
        );
        assert!(
            parse(args(&[
                "polytime",
                "run",
                "sum.poly",
                "--interpreter",
                "--engine=wasm",
            ]))
            .is_err()
        );
        assert!(
            parse(args(&["polytime", "run", "sum.poly", "--engine"])).is_err()
        );
    }

    #[test]
    fn run_selects_cost_equation_before_guest_arguments() {
        assert_eq!(
            parse(args(&[
                "polytime",
                "run",
                "--cost-equation",
                "steady-state",
                "sum.poly",
                "--",
                "4",
                "5",
            ]))
            .unwrap(),
            Command::Run {
                args: vec!["4".into(), "5".into()],
                cost: BuiltinCost::SteadyState,
                engine: Engine::Auto,
                input: "sum.poly".into(),
            }
        );
        assert_eq!(
            parse(args(&[
                "polytime",
                "sum.poly",
                "--cost=steady-state",
                "4",
                "5",
            ]))
            .unwrap(),
            Command::Run {
                args: vec!["4".into(), "5".into()],
                cost: BuiltinCost::SteadyState,
                engine: Engine::Auto,
                input: "sum.poly".into(),
            }
        );
        assert_eq!(
            parse(args(&[
                "polytime",
                "run",
                "sum.poly",
                "--",
                "--cost",
                "steady-state",
            ]))
            .unwrap(),
            Command::Run {
                args: vec!["--cost".into(), "steady-state".into()],
                cost: BuiltinCost::PaperIndis2026,
                engine: Engine::Auto,
                input: "sum.poly".into(),
            }
        );
    }

    #[test]
    fn plan_selects_cost_equation() {
        assert_eq!(
            parse(args(&["polytime", "plan", "module.poly"])).unwrap(),
            Command::Plan {
                cost: BuiltinCost::PaperIndis2026,
                input: "module.poly".into(),
            }
        );
        assert_eq!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--cost=steady-state",
            ]))
            .unwrap(),
            Command::Plan {
                cost: BuiltinCost::SteadyState,
                input: "module.poly".into(),
            }
        );
        assert!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--cost",
                "unknown",
            ]))
            .is_err()
        );
    }
}
