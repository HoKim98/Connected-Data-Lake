//! Runs one unit per frontend through every plugin and backend the facade
//! redistributes, each composed into a `polytime::Runtime`.
//!
//! The C frontend reads the kernel unit, keeps the bitcode clang writes
//! from it and writes its container, the LLVM frontend reads that bitcode
//! into the records and directives the C frontend answers, the PolyASM
//! frontend reads the guest container and the container the C frontend
//! writes, and the polysrc frontend reads every unit this runner names, once
//! into PolyASM IR alone and once carried on into Pulley bytecode. One chain
//! of every
//! plugin rewrites each program, and each backend answers the extent its walk
//! asks of a machine: the ahead-of-time backend for the loaded program, the
//! stepping and lazy backends for its entry. Every answer is one
//! `key<TAB>value` fact; a component that stops writes its stop as the fact
//! and the command ends with a failure once every unit has run.

use std::{
    fmt::{self, Display},
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use polyasm_format::ir::Program;
use polytime::Runtime;
use polytime::backend_aot::AheadOfTime;
use polytime::backend_interpret::InterpretBackend;
use polytime::backend_jit::JitBackend;
use polytime::core::{
    backend::{Extent, Reach},
    capability::Capabilities,
    frontend::Frontend,
    geometry::{guest_address_bytes, stack_base_for},
    plugin::{ChainPlugin, Guard},
};
use polytime::frontend_c::CFrontend;
use polytime::frontend_cranelift::CraneliftFrontend;
use polytime::frontend_llvm::LlvmFrontend;
use polytime::frontend_polyasm::PolyasmFrontend;
use polytime::plugin_admission::AdmissionPlugin;
use polytime::plugin_bounds::BoundsPlugin;
use polytime::plugin_cost::CostPlugin;
use polytime::plugin_fuel::FuelPlugin;
use polytime::plugin_loops::LoopsPlugin;

use crate::{
    consts::{
        ARTIFACTS_DIR, C_UNIT, COMPOSE_BITCODE, COMPOSE_DIR,
        COMPOSE_FACTS_FILE, COMPOSE_WRITTEN, PACKAGE, POLYSRC_UNITS,
        PULLEY_TARGET,
    },
    lane::Artifact,
    output::Facts,
    run::Host,
};

/// Run one unit per frontend through every plugin and backend
#[derive(Debug, Args)]
pub(crate) struct ComposeArgs {
    /// The `.poly` container the PolyASM frontend reads; the guest the
    /// measurement builds under the build root by default
    #[arg(long, value_name = "PATH")]
    poly: Option<PathBuf>,

    /// The C unit the C frontend reads and writes the container of
    #[arg(long, value_name = "PATH", default_value = C_UNIT)]
    c_unit: PathBuf,

    #[command(flatten)]
    c: CFrontend,

    /// Where the facts of the composition are written; `compose.tsv` under
    /// the build root by default
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    #[command(flatten)]
    cost: CostPlugin,

    #[command(flatten)]
    fuel: FuelPlugin,
}

/// Every plugin the facade redistributes, chained in the order a guard
/// reads them: admission first, then bounds over the whole guest window,
/// loops, fuel and cost.
type Checks = ChainPlugin<
    AdmissionPlugin,
    ChainPlugin<
        BoundsPlugin,
        ChainPlugin<LoopsPlugin, ChainPlugin<FuelPlugin, CostPlugin>>,
    >,
>;

impl ComposeArgs {
    /// Answers a fresh chain of every plugin under this command's options.
    fn checks(&self) -> Checks {
        ChainPlugin {
            first: AdmissionPlugin::default(),
            second: ChainPlugin {
                first: BoundsPlugin::from(guest_address_bytes()),
                second: ChainPlugin {
                    first: LoopsPlugin::default(),
                    second: ChainPlugin {
                        first: self.fuel,
                        second: self.cost.clone(),
                    },
                },
            },
        }
    }
}

/// One named source unit a frontend reads.
struct Unit {
    /// The name every fact of this unit carries.
    name: String,
    /// The bytes the frontend translates.
    source: Vec<u8>,
}

/// Runs every unit through every component and writes the facts.
pub(crate) fn compose(
    args: &ComposeArgs,
    host: &Host<'_>,
) -> io::Result<ExitCode> {
    let root = host.build_root.join(COMPOSE_DIR);
    fs::create_dir_all(&root)?;
    let mut facts = Facts::logged(
        &args
            .output
            .clone()
            .unwrap_or_else(|| host.build_root.join(COMPOSE_FACTS_FILE)),
    )?;
    let poly = args.poly.clone().unwrap_or_else(|| {
        host.build_root
            .join(ARTIFACTS_DIR)
            .join(Artifact::Poly.directory())
            .join(Artifact::Poly.file(&PACKAGE.replace('-', "_")))
    });
    let (c, bitcode) = kept(&args.c, root.join(COMPOSE_BITCODE));
    let mut stopped = false;
    stopped |= through(
        &mut facts,
        args,
        "c",
        |_| Runtime::new(c.clone(), (), (), ()),
        unit(&args.c_unit),
    )?;
    let written = root.join(COMPOSE_WRITTEN);
    let container = match fs::read(&args.c_unit) {
        Ok(source) => c
            .translate(&source)
            .map_err(|error| error.to_string())
            .and_then(|program| {
                program.encoded().map(<[u8]>::to_vec).ok_or_else(|| {
                    String::from("the C frontend answers no container")
                })
            }),
        Err(error) => Err(error.to_string()),
    };
    match container {
        Ok(container) => {
            fs::write(&written, &container)?;
            facts.say(
                "compose_c_container",
                format_args!("bytes={}", container.len()),
            )?;
        }
        Err(error) => {
            stopped = true;
            facts.say("compose_c_container_stop", error)?;
        }
    }
    stopped |= through(
        &mut facts,
        args,
        "llvm",
        |_| Runtime::new(LlvmFrontend::default(), (), (), ()),
        unit(&bitcode),
    )?;
    let mut containers = unit(&poly).unwrap_or_default();
    if let Ok(mut held) = unit(&written) {
        containers.append(&mut held);
    }
    stopped |= through(
        &mut facts,
        args,
        "polyasm",
        |source| -> Runtime<PolyasmFrontend> {
            Runtime::polyasm(
                polytime::pointer_width(source)
                    .ok()
                    .and_then(stack_base_for),
            )
        },
        if containers.is_empty() {
            unit(&poly)
        } else {
            Ok(containers)
        },
    )?;
    let units = Ok(POLYSRC_UNITS
        .iter()
        .map(|(name, source)| Unit {
            name: (*name).into(),
            source: source.as_bytes().to_vec(),
        })
        .collect::<Vec<_>>());
    stopped |= through(
        &mut facts,
        args,
        "polysrc",
        |_| Runtime::new(CraneliftFrontend::default(), (), (), ()),
        units,
    )?;
    let units = Ok(POLYSRC_UNITS
        .iter()
        .map(|(name, source)| Unit {
            name: (*name).into(),
            source: source.as_bytes().to_vec(),
        })
        .collect::<Vec<_>>());
    stopped |= through(
        &mut facts,
        args,
        "pulley",
        |_| Runtime::new(pulley(), (), (), ()),
        units,
    )?;
    Ok(if stopped {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Answers the C frontend of this command set to keep the bitcode clang
/// writes from the C unit, and the place it keeps it at: the place the
/// command line names, or `bitcode` where the command line leaves it open.
fn kept(frontend: &CFrontend, bitcode: PathBuf) -> (CFrontend, PathBuf) {
    let mut frontend = frontend.clone();
    let bitcode = match &frontend.bitcode {
        Some(path) => PathBuf::from(path),
        None => {
            frontend.bitcode = Some(bitcode.to_string_lossy().into_owned());
            bitcode
        }
    };
    (frontend, bitcode)
}

/// Answers the Cranelift frontend set to carry PolyASM IR on through
/// Cranelift's Pulley ISA into the container's Pulley bytecode, every other
/// setting at its default.
fn pulley() -> CraneliftFrontend {
    let mut frontend = CraneliftFrontend::default();
    frontend.target = Some(String::from(PULLEY_TARGET));
    frontend
}

/// Reads one unit off disk, named after its file.
fn unit(path: &Path) -> io::Result<Vec<Unit>> {
    Ok(vec![Unit {
        name: path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into()),
        source: fs::read(path)?,
    }])
}

/// Runs every unit through the runtime `runtime` composes for it, under the
/// plugin chain and each backend, and answers whether any of them stopped;
/// units that stay unread stop the frontend by name.
fn through<F>(
    facts: &mut Facts,
    args: &ComposeArgs,
    name: &str,
    runtime: impl Fn(&[u8]) -> Runtime<F>,
    units: io::Result<Vec<Unit>>,
) -> io::Result<bool>
where
    F: Frontend,
{
    let units = match units {
        Ok(units) => units,
        Err(error) => {
            facts.say(format!("compose_{name}_stop"), error)?;
            return Ok(true);
        }
    };
    let capabilities = Capabilities::NATIVE;
    let mut stopped = false;
    for unit in &units {
        let key = format!("compose_{name}_{}", unit.name);
        let composed = runtime(&unit.source).with_plugin(args.checks());
        let program =
            composed.translate(&unit.source).and_then(|mut program| {
                composed.transform(&mut program, &capabilities)?;
                Ok(program)
            });
        let program = match program {
            Ok(program) => program,
            Err(error) => {
                stopped = true;
                facts.say(format!("{key}_stop"), error)?;
                continue;
            }
        };
        let mut roles = Vec::new();
        composed
            .plugin()
            .names(&mut |role| roles.push(role.as_str()));
        facts.say(format!("{key}_plugins"), roles.join(","))?;
        let entered = program.entry().map_or(Reach::Loaded, Reach::Entered);
        let extents = [
            (
                "aot",
                runtime(&unit.source)
                    .with_plugin(args.checks())
                    .with_backend(AheadOfTime::default())
                    .extent(&program, Reach::Loaded, &capabilities),
            ),
            (
                "interpret",
                runtime(&unit.source)
                    .with_plugin(args.checks())
                    .with_backend(InterpretBackend::default())
                    .extent(&program, entered, &capabilities),
            ),
            (
                "jit",
                runtime(&unit.source)
                    .with_plugin(args.checks())
                    .with_backend(JitBackend::default())
                    .extent(&program, entered, &capabilities),
            ),
        ];
        for (backend, extent) in extents {
            match extent {
                Ok(extent) => {
                    facts.say(format!("{key}_{backend}"), Spelled(extent))?
                }
                Err(error) => {
                    stopped = true;
                    facts.say(format!("{key}_{backend}_stop"), error)?;
                }
            }
        }
    }
    Ok(stopped)
}

/// One extent, spelled as its three counts.
struct Spelled(Extent);

impl Display for Spelled {
    fn fmt(&self, into: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Extent {
            records,
            directives,
            widest,
        } = self.0;
        write!(
            into,
            "records={records} directives={directives} widest={widest}"
        )
    }
}
