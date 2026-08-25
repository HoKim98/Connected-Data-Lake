use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use polytime_compiler::BuiltinCost;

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

/// Execution-enforced per-query call bounds for one guest-work lifecycle.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkBudget {
    pub heap_allocs: u64,
    pub heap_deallocs: u64,
    pub polls: u64,
}

/// External placement inputs consumed only by automatic planning/execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementSources {
    pub dra_devices: Vec<String>,
    pub input_bytes_per_query: u64,
    pub kprobe: Option<String>,
    pub output_bytes_per_query: u64,
    pub prometheus: Option<String>,
    pub queries: u64,
    pub work: Option<u32>,
    pub work_budget: Option<WorkBudget>,
    specified: bool,
}

impl Default for PlacementSources {
    #[inline]
    fn default() -> Self {
        Self {
            dra_devices: Vec::new(),
            input_bytes_per_query: 0,
            kprobe: None,
            output_bytes_per_query: 0,
            prometheus: None,
            queries: 1,
            work: None,
            work_budget: None,
            specified: false,
        }
    }
}

impl PlacementSources {
    /// Returns whether the command line supplied any placement input.
    #[inline]
    pub const fn is_specified(&self) -> bool {
        self.specified
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Compile {
        includes: Vec<String>,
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
        placement: PlacementSources,
    },
    RecoverRust {
        input: String,
        output: Option<String>,
    },
    RecoverSource {
        input: String,
        output: Option<String>,
    },
    RejectWasm {
        input: String,
    },
    Run {
        args: Vec<String>,
        cost: BuiltinCost,
        engine: Engine,
        input: String,
        placement: PlacementSources,
        show_placement: bool,
    },
    Validate {
        input: String,
    },
    Version,
}

const WORK_BUDGET_USAGE: &str =
    "--work-budget requires <polls>:<allocs>:<deallocs> u64 bounds";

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
        "compile-rust" => compile_command!(rest, Rust),
        "compile-wasm" => single_input!(rest, RejectWasm, "compile-wasm"),
        "disassemble" => single_input!(rest, Disassemble, "disassemble"),
        "emit" => parse_emit(rest),
        "hello" => parse_hello(rest),
        "inspect" => single_input!(rest, Inspect, "inspect"),
        "plan" => parse_plan(rest),
        "recover-rust" => parse_recover(rest, true),
        "recover-source" => parse_recover(rest, false),
        "run" => parse_run(rest, None),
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
    let mut includes = Vec::new();
    let mut input = None;
    let mut output = None;
    let mut release = false;

    while let Some(arg) = args.next()? {
        match arg.as_str() {
            "--release" | "-O" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz" => {
                release = true
            }
            "-O0" => release = false,
            "-o" | "--output" => {
                output = Some(args.value("--output")?);
            }
            "-I" | "--include-directory" => {
                let directory = args.value("--include-directory")?;
                includes.push(reject_rust_include(language, directory)?);
            }
            value if value.starts_with("-I") => {
                let directory = value["-I".len()..].to_owned();
                includes.push(reject_rust_include(language, directory)?);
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
        includes,
        input,
        language,
        output,
        release,
    })
}

/// Refuses an `#include` search path for Rust, which names no preprocessor.
fn reject_rust_include(
    language: Language,
    directory: String,
) -> Result<String, String> {
    match language {
        Language::Rust => {
            Err("Rust has no `#include`, so -I names nothing".into())
        }
        Language::C | Language::Cpp => Ok(directory),
    }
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
    let mut placement = PlacementSources::default();

    while let Some(arg) = args.next()? {
        if cost_option!(arg, args, cost) {
            continue;
        }
        if placement_option(&arg, &mut args, &mut placement)? {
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
        placement,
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
    let mut placement = PlacementSources::default();
    let mut show_placement = false;
    let mut values = Vec::new();
    let mut positional = false;

    while let Some(arg) = args.next()? {
        if !positional && cost_option!(arg, args, cost) {
            continue;
        }
        if !positional && parse_engine_option(&arg, &mut args, &mut engine)? {
            continue;
        }
        if !positional && placement_option(&arg, &mut args, &mut placement)? {
            continue;
        }
        match arg.as_str() {
            "--" if !positional => positional = true,
            "--show-placement" if !positional => show_placement = true,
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
        placement,
        show_placement,
    })
}

fn placement_option(
    argument: &str,
    arguments: &mut Arguments,
    sources: &mut PlacementSources,
) -> Result<bool, String> {
    if argument == "--prometheus" {
        let path = arguments.value("--prometheus")?;
        set_path(&mut sources.prometheus, "--prometheus", path)?;
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--kprobe" {
        let path = arguments.value("--kprobe")?;
        set_path(&mut sources.kprobe, "--kprobe", path)?;
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--dra-device" {
        sources.dra_devices.push(arguments.value("--dra-device")?);
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--queries" {
        sources.queries = parse_queries(&arguments.value("--queries")?)?;
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--input-bytes-per-query" {
        sources.input_bytes_per_query = parse_bytes(
            &arguments.value("--input-bytes-per-query")?,
            "--input-bytes-per-query",
        )?;
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--output-bytes-per-query" {
        sources.output_bytes_per_query = parse_bytes(
            &arguments.value("--output-bytes-per-query")?,
            "--output-bytes-per-query",
        )?;
        sources.specified = true;
        return Ok(true);
    }
    if let Some(path) = argument.strip_prefix("--prometheus=") {
        set_path(&mut sources.prometheus, "--prometheus", path.to_owned())?;
        sources.specified = true;
        return Ok(true);
    }
    if let Some(path) = argument.strip_prefix("--kprobe=") {
        set_path(&mut sources.kprobe, "--kprobe", path.to_owned())?;
        sources.specified = true;
        return Ok(true);
    }
    if let Some(device) = argument.strip_prefix("--dra-device=") {
        if device.is_empty() {
            return Err("--dra-device requires a value".into());
        }
        sources.dra_devices.push(device.to_owned());
        sources.specified = true;
        return Ok(true);
    }
    if let Some(queries) = argument.strip_prefix("--queries=") {
        sources.queries = parse_queries(queries)?;
        sources.specified = true;
        return Ok(true);
    }
    if let Some(bytes) = argument.strip_prefix("--input-bytes-per-query=") {
        sources.input_bytes_per_query =
            parse_bytes(bytes, "--input-bytes-per-query")?;
        sources.specified = true;
        return Ok(true);
    }
    if let Some(bytes) = argument.strip_prefix("--output-bytes-per-query=") {
        sources.output_bytes_per_query =
            parse_bytes(bytes, "--output-bytes-per-query")?;
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--work" {
        sources.work = Some(parse_work(&arguments.value("--work")?)?);
        sources.specified = true;
        return Ok(true);
    }
    if let Some(id) = argument.strip_prefix("--work=") {
        sources.work = Some(parse_work(id)?);
        sources.specified = true;
        return Ok(true);
    }
    if argument == "--work-budget" {
        sources.work_budget =
            Some(parse_work_budget(&arguments.value("--work-budget")?)?);
        sources.specified = true;
        return Ok(true);
    }
    if let Some(budget) = argument.strip_prefix("--work-budget=") {
        sources.work_budget = Some(parse_work_budget(budget)?);
        sources.specified = true;
        return Ok(true);
    }
    Ok(false)
}

fn parse_work(value: &str) -> Result<u32, String> {
    let parsed = match value.strip_prefix("0x") {
        Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
        None => value.parse::<u32>(),
    };
    parsed.map_err(|_| {
        format!("--work requires a decimal or 0x u32 identity: {value}")
    })
}

fn parse_work_budget(value: &str) -> Result<WorkBudget, String> {
    let mut fields = value.split(':');
    let polls = parse_work_bound(fields.next())?;
    let heap_allocs = parse_work_bound(fields.next())?;
    let heap_deallocs = parse_work_bound(fields.next())?;
    if fields.next().is_some() {
        return Err(WORK_BUDGET_USAGE.into());
    }
    Ok(WorkBudget {
        heap_allocs,
        heap_deallocs,
        polls,
    })
}

fn parse_work_bound(field: Option<&str>) -> Result<u64, String> {
    field
        .and_then(|field| field.parse::<u64>().ok())
        .ok_or_else(|| WORK_BUDGET_USAGE.into())
}

fn parse_bytes(value: &str, option: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("{option} requires a u64 byte count"))
}

fn parse_queries(value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|queries| *queries != 0)
        .ok_or_else(|| "--queries requires a positive u64".into())
}

/// Records one single-valued telemetry transport path for `name`.
fn set_path(
    slot: &mut Option<String>,
    name: &str,
    path: String,
) -> Result<(), String> {
    if path.is_empty() {
        return Err(format!("{name} requires a value"));
    }
    if slot.replace(path).is_some() {
        return Err(format!("{name} may be specified only once"));
    }
    Ok(())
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
    args: ::alloc::vec::IntoIter<String>,
}

impl Arguments {
    fn new(args: Vec<String>) -> Self {
        Self {
            args: args.into_iter(),
        }
    }

    #[inline]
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
    fn work_options_are_auto_placement_inputs() {
        let command = parse(args(&[
            "polytime",
            "plan",
            "input.poly",
            "--work=0xfa6cae43",
            "--work-budget",
            "8:1024:1024",
        ]))
        .unwrap();
        let Command::Plan { placement, .. } = command else {
            panic!("work options did not reach the plan placement inputs");
        };
        assert!(placement.is_specified());
        assert_eq!(placement.work, Some(0xfa6c_ae43));
        assert_eq!(
            placement.work_budget,
            Some(WorkBudget {
                heap_allocs: 1024,
                heap_deallocs: 1024,
                polls: 8,
            })
        );
    }

    #[test]
    fn work_identity_and_budget_fail_closed() {
        for arguments in [
            vec!["polytime", "plan", "input.poly", "--work", "zero"],
            vec!["polytime", "plan", "input.poly", "--work-budget", "8:1024"],
            vec!["polytime", "plan", "input.poly", "--work-budget", "8:1:2:3"],
            vec!["polytime", "plan", "input.poly", "--work-budget", "a:1:2"],
        ] {
            assert!(
                parse(args(&arguments)).is_err(),
                "accepted an unbounded work selection: {arguments:?}",
            );
        }
    }

    #[test]
    fn rust_source_compiles_through_the_frontend() {
        assert_eq!(
            parse(args(&["polytime", "compile-rust", "input.rs"])).unwrap(),
            Command::Compile {
                includes: Vec::new(),
                input: String::from("input.rs"),
                language: Language::Rust,
                output: String::from("input.poly"),
                release: false,
            },
        );
        assert_eq!(
            parse(args(&["polytime", "compile-ada", "input.adb"])).unwrap_err(),
            "unknown subcommand: compile-ada"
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
                placement: PlacementSources::default(),
                show_placement: false,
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
                placement: PlacementSources::default(),
                show_placement: false,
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
                placement: PlacementSources::default(),
                show_placement: false,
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
    fn run_requests_the_eager_function_placement_report() {
        assert!(matches!(
            parse(args(
                &["polytime", "run", "mixed.poly", "--show-placement",]
            )),
            Ok(Command::Run {
                engine: Engine::Auto,
                show_placement: true,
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
                placement: PlacementSources::default(),
                show_placement: false,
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
                placement: PlacementSources::default(),
                show_placement: false,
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
                placement: PlacementSources::default(),
                show_placement: false,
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
                placement: PlacementSources::default(),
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
                placement: PlacementSources::default(),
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

    #[test]
    fn auto_commands_accept_normalized_cloud_placement_sources() {
        let sources = PlacementSources {
            dra_devices: vec![String::from(concat!(
                "fpga:fpga0@00000000000000000000000000000000",
                "00000000000000000000000000000001:",
                "verilog:xilinx-zynq-7000-100mhz",
            ))],
            input_bytes_per_query: 4096,
            kprobe: Some(String::from("records.kprobe")),
            output_bytes_per_query: 512,
            prometheus: Some(String::from("metrics.prom")),
            queries: 32,
            work: None,
            work_budget: None,
            specified: true,
        };
        assert!(matches!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--prometheus=metrics.prom",
                "--kprobe=records.kprobe",
                "--dra-device",
                concat!(
                    "fpga:fpga0@00000000000000000000000000000000",
                    "00000000000000000000000000000001:",
                    "verilog:xilinx-zynq-7000-100mhz",
                ),
                "--queries=32",
                "--input-bytes-per-query=4096",
                "--output-bytes-per-query",
                "512",
            ])),
            Ok(Command::Plan { placement, .. }) if placement == sources
        ));
        assert!(matches!(
            parse(args(&[
                "polytime",
                "run",
                "module.poly",
                concat!(
                    "--dra-device=fpga:fpga0@",
                    "00000000000000000000000000000000",
                    "00000000000000000000000000000001:",
                    "verilog:xilinx-zynq-7000-100mhz",
                ),
                "--prometheus",
                "metrics.prom",
                "--kprobe",
                "records.kprobe",
                "--queries",
                "32",
                "--input-bytes-per-query",
                "4096",
                "--output-bytes-per-query=512",
            ])),
            Ok(Command::Run { placement, .. }) if placement == sources
        ));

        for option in [
            ["--queries", "1"],
            ["--input-bytes-per-query", "0"],
            ["--output-bytes-per-query", "0"],
        ] {
            let command = parse(args(&[
                "polytime",
                "run",
                "module.poly",
                "--engine",
                "ebpf",
                option[0],
                option[1],
            ]))
            .unwrap();
            let Command::Run { placement, .. } = command else {
                panic!("expected run command")
            };
            assert!(placement.is_specified());
        }
        assert!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--prometheus=a",
                "--prometheus=b",
            ]))
            .is_err()
        );
        assert!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--kprobe=a",
                "--kprobe=b",
            ]))
            .is_err()
        );
        assert!(
            parse(args(&["polytime", "plan", "module.poly", "--kprobe="]))
                .is_err()
        );
        assert!(
            parse(args(&["polytime", "plan", "module.poly", "--queries=0",]))
                .is_err()
        );
        assert!(
            parse(args(&[
                "polytime",
                "plan",
                "module.poly",
                "--input-bytes-per-query=invalid",
            ]))
            .is_err()
        );
    }
}
