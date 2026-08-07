use std::{format, fs, string::String};

use polyasm::Module;

pub use crate::error::{Error, Result};
use crate::{
    RUST_TARGET_SPEC, args::Command, artifact, example, report, runner, source,
};

pub const HELP: &str = "\
PolyASM bytecode compiler and runtime

Usage:
  polytime <module.poly> [--cost <equation>] [--engine <engine>] [-- <args>...]
  polytime run <module.poly> [--cost <equation>] [--engine <engine>] [-- <args>...]
  polytime compile-rust <input.rs> [-o <output.poly>] [--release]
  polytime compile-c <input.c> [-o <output.poly>] [--release]
  polytime compile-cpp <input.cpp> [-o <output.poly>] [--release]
  polytime rustc --target polyasm-unknown-unknown <input.rs> [-o <output.poly>]
  polytime hello [-o <output.poly>]
  polytime validate <module.poly>
  polytime disassemble <module.poly>
  polytime inspect <module.poly>
  polytime recover-source <module.poly> [-o <output>]
  polytime recover-rust <module.poly> [-o <output.rs>]
  polytime plan <module.poly> [--cost <equation>]
  polytime emit <module.poly> --target <target> [-o <output>]
  polytime target-spec

Cost equations:
  paper-indis-2026 (default), steady-state

Execution engines:
  auto (default), ebpf (user-space), interpreter
  wasm (PolyASM internal runtime; no Wasmtime)
  --interpreter remains an alias for --engine interpreter

Emission targets:
  wasm, rust, ebpf, xdp, cxl, cuda, dpa, ptx, p4, llvm-bridge
  verilog:<board>, native:x86_64, native:aarch64, native:riscv64
FPGA boards:
  xilinx-zynq-7000-100mhz, xilinx-alveo-u250-250mhz, intel-agilex-300mhz
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    None,
    Text(String),
}

impl Output {
    #[inline]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Text(text) => Some(text),
        }
    }
}

macro_rules! with_module {
    ($input:expr, |$module:ident| $body:expr) => {{
        let $module = read_module(&$input)?;
        $body
    }};
}

pub fn execute(command: Command) -> Result<Output> {
    match command {
        Command::Compile {
            input,
            language,
            output,
            release,
        } => {
            let input_text = fs::read_to_string(&input)
                .map_err(|error| Error::message(format!("{input}: {error}")))?;
            write(&output, &source::compile(&input_text, language, release)?)?;
            Ok(Output::None)
        }
        Command::Disassemble { input } => with_module!(input, |module| {
            Ok(Output::Text(polyasm::disassemble(&module)))
        }),
        Command::Emit {
            input,
            output,
            target,
        } => with_module!(input, |module| {
            let bytes = artifact::emit(&module, &target)?.into_bytes();
            write(&output, &bytes)?;
            Ok(Output::None)
        }),
        Command::Help => Ok(Output::Text(HELP.into())),
        Command::Hello { output } => {
            write(&output, &polyasm::encode(&example::hello())?)?;
            Ok(Output::None)
        }
        Command::Inspect { input } => with_module!(input, |module| {
            Ok(Output::Text(report::inspect(&module)))
        }),
        Command::Plan { cost, input } => with_module!(input, |module| {
            Ok(Output::Text(report::plan(&module, cost)?))
        }),
        Command::RecoverRust { input, output } => {
            with_module!(input, |module| {
                let source = source::recover_rust(&module)?;
                match output {
                    Some(output) => {
                        write(&output, source.as_bytes())?;
                        Ok(Output::None)
                    }
                    None => Ok(Output::Text(source)),
                }
            })
        }
        Command::RecoverSource { input, output } => {
            with_module!(input, |module| {
                let source = source::recover_source(&module)?;
                match output {
                    Some(output) => {
                        write(&output, source.as_bytes())?;
                        Ok(Output::None)
                    }
                    None => Ok(Output::Text(source)),
                }
            })
        }
        Command::Run {
            args,
            cost,
            engine,
            input,
        } => with_module!(input, |module| {
            runner::run(&module, &args, cost, engine).map(Output::Text)
        }),
        Command::TargetSpec => {
            Ok(Output::Text(format!("{RUST_TARGET_SPEC}\n")))
        }
        Command::Validate { input } => with_module!(input, |_module| {
            Ok(Output::Text("valid\n".into()))
        }),
        Command::Version => Ok(Output::Text(format!(
            "polytime {}\n",
            env!("CARGO_PKG_VERSION")
        ))),
    }
}

fn read_module(path: &str) -> Result<Module> {
    let bytes = fs::read(path)
        .map_err(|error| Error::message(format!("{path}: {error}")))?;
    Ok(polyasm::decode(&bytes)?)
}

fn write(path: &str, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)
        .map_err(|error| Error::message(format!("{path}: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_commands_do_not_touch_the_filesystem() {
        assert_eq!(execute(Command::Help).unwrap().text(), Some(HELP));
        assert!(HELP.contains("--engine <engine>"));
        assert!(HELP.contains("PolyASM internal runtime; no Wasmtime"));
        let spec = execute(Command::TargetSpec).unwrap();
        assert!(spec.text().unwrap().contains(crate::RUST_TARGET));
        assert!(
            execute(Command::Version)
                .unwrap()
                .text()
                .unwrap()
                .starts_with("polytime ")
        );
    }
}
