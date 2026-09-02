#[cfg(test)]
use alloc::string::ToString;
use alloc::{format, string::String};

use polyasm::Module;

pub use crate::error::{Error, Result};
use crate::{
    args::{Command, Engine},
    artifact, cloud, example, report, runner, source, work,
};

pub use crate::consts::HELP;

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

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "execute_command",
    level = tracing::Level::INFO,
    skip(command),
    err(Display),
))]
pub fn execute(command: Command) -> Result<Output> {
    match command {
        Command::Compile {
            input,
            language,
            includes,
            output,
            release,
        } => {
            let input_text = ::polytime_runtime::linux::read_to_string(&input)
                .map_err(|error| Error::message(format!("{input}: {error}")))?;
            let resolver = source::Includes::new(&input, &includes);
            write(
                &output,
                &source::compile(&input_text, language, release, &resolver)?,
            )?;
            Ok(Output::None)
        }
        Command::Disassemble { input } => with_module!(input, |module| {
            Ok(Output::Text(::polyasm::disassemble(&module)))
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
            write(&output, &::polyasm::encode(&example::hello()?)?)?;
            Ok(Output::None)
        }
        Command::Inspect { input } => with_module!(input, |module| {
            Ok(Output::Text(report::inspect(&module)))
        }),
        Command::Plan {
            cost,
            input,
            placement,
        } => {
            let bytes = read(&input)?;
            let sources = placement;
            let placement = cloud::placement(&sources)?;
            if let Some(text) = work::plan(&bytes, cost, &placement, &sources)?
            {
                return Ok(Output::Text(text));
            }
            let module = ::polyasm::decode(&bytes)?;
            Ok(Output::Text(report::plan_with_placement(
                &module, cost, &placement,
            )?))
        }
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
                let units = source::recover_units(&module)?;
                match output {
                    Some(output) => {
                        write(&output, units[0].1.as_bytes())?;
                        for (path, contents) in &units[1..] {
                            write(
                                &sibling(&output, path)?,
                                contents.as_bytes(),
                            )?;
                        }
                        Ok(Output::None)
                    }
                    None if units.len() == 1 => {
                        Ok(Output::Text(units[0].1.clone()))
                    }
                    None => Err(Error::message(format!(
                        "module retains {} source units: -o <path> is required to restore every `#include`d unit beside it",
                        units.len()
                    ))),
                }
            })
        }
        Command::RejectWasm { input } => Err(Error::message(format!(
            "Wasm-to-PolyASM conversion is deliberately unsupported: `{input}` cannot carry PolyASM's fixed-memory, source, and Always proof contract"
        ))),
        Command::Run {
            args,
            cost,
            engine,
            input,
            placement,
            show_placement,
        } => {
            let bytes = read(&input)?;
            if engine == Engine::Auto {
                let sources = placement;
                let placement = cloud::placement(&sources)?;
                if let Some(text) = work::run(
                    &bytes,
                    &args,
                    cost,
                    &placement,
                    &sources,
                    show_placement,
                )? {
                    return Ok(Output::Text(text));
                }
                let module = ::polyasm::decode(&bytes)?;
                return if show_placement {
                    runner::run_with_placement_report(
                        &module, &args, cost, &placement,
                    )
                    .map(Output::Text)
                } else {
                    runner::run_with_placement(&module, &args, cost, &placement)
                        .map(Output::Text)
                };
            }
            let module = ::polyasm::decode(&bytes)?;
            if placement.is_specified() {
                Err(Error::message(
                    "workload, work, Prometheus, and DRA placement options require --engine auto",
                ))
            } else if show_placement {
                Err(Error::message("--show-placement requires --engine auto"))
            } else {
                runner::run(&module, &args, cost, engine).map(Output::Text)
            }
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

fn read(path: &str) -> Result<::alloc::vec::Vec<u8>> {
    ::polytime_runtime::linux::read(path)
        .map_err(|error| Error::message(format!("{path}: {error}")))
}

#[inline]
fn read_module(path: &str) -> Result<Module> {
    Ok(::polyasm::decode(&read(path)?)?)
}

/// Places one recovered unit at its recorded path beside the primary output.
///
/// The recorded spelling is the `#include` spelling, so it must stay inside
/// the output's own directory; no directory is created.
fn sibling(output: &str, path: &str) -> Result<String> {
    if path.is_empty() || path.starts_with('/') || path.contains("..") {
        return Err(Error::message(format!(
            "recovered unit path `{path}` escapes the output directory"
        )));
    }
    Ok(match output.rfind('/') {
        Some(cut) => format!("{}/{path}", &output[..cut]),
        None => String::from(path),
    })
}

fn write(path: &str, bytes: &[u8]) -> Result<()> {
    ::polytime_runtime::linux::write(path, bytes)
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
        assert!(HELP.contains("cargo build --target polyasm-unknown-unknown"));
        assert!(HELP.contains("polyasm_region_preparation_ns"));
        assert!(HELP.contains("proof=PortableBootstrap optimal=false"));
        assert!(HELP.contains("wasm/native and the reserved emulator ID"));
        assert!(HELP.contains("--work-budget <polls>:<allocs>:<deallocs>"));
        assert!(HELP.contains("never as a module entry"));
        assert!(HELP.contains("steady-state (the same equation"));
        assert!(HELP.contains("polytime compile-rust <input.rs>"));
        let error = execute(Command::RejectWasm {
            input: String::from("guest.wasm"),
        })
        .unwrap_err();
        assert!(error.to_string().contains("deliberately unsupported"));
        assert!(
            execute(Command::Version)
                .unwrap()
                .text()
                .unwrap()
                .starts_with("polytime ")
        );
    }
}
