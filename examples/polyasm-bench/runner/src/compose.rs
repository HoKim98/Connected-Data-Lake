//! Runs one unit per frontend through every plugin and backend the facade
//! redistributes, each composed into a `polytime::Runtime`.
//!
//! The C frontend reads the kernel unit and writes its program as the image
//! the PolyASM frontend reads beside the guest image, and the Cranelift
//! frontend reads every polysrc unit this runner names. One chain of every
//! plugin rewrites each program, and each backend carries it onto the PolyASM
//! machine: the ahead-of-time backend every record, the interpreted and the
//! just-in-time backends the entry. Every answer is one `key<TAB>value` fact;
//! a component that stops writes its stop as the fact and the command ends
//! with a failure once every unit has run.

use std::{
    fmt::Debug,
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use polytime::Runtime;
use polytime::backend_aot::AotBackend;
use polytime::backend_interpret::InterpretBackend;
use polytime::backend_jit::JitBackend;
use polytime::core::{
    Result,
    backend::Backend,
    frontend::Frontend,
    machine::Machine,
    plugin::{Guard, Plugin},
};
use polytime::frontend_c::CFrontend;
use polytime::frontend_cranelift::CraneliftFrontend;
use polytime::frontend_polyasm::PolyasmFrontend;
use polytime::machine_polyasm::PolyasmMachine;
use polytime::plugin_admission::AdmissionPlugin;
use polytime::plugin_bounds::BoundsPlugin;
use polytime::plugin_cost::CostPlugin;
use polytime::plugin_fuel::FuelPlugin;
use polytime::plugin_loops::LoopsPlugin;

use crate::{
    consts::{
        ARTIFACTS_DIR, C_UNIT, COMPOSE_DIR, COMPOSE_FACTS_FILE,
        COMPOSE_WRITTEN, PACKAGE, POLYSRC_UNITS,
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

    /// The language Clang reads the C unit as: `c` or `c++`
    #[arg(long, value_name = "LANGUAGE", default_value = "c")]
    c_language: String,

    /// Where the facts of the composition are written; `compose.tsv` under
    /// the build root by default
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// The cost budget of each record, unbounded by default
    #[arg(long, value_name = "PRICE")]
    cost: Option<u64>,

    /// The steps the runs of one instance take in all, unbounded by default
    #[arg(long, value_name = "STEPS")]
    fuel: Option<u64>,
}

/// Every plugin the facade redistributes, chained in the order a guard
/// reads them: admission first, then bounds, loops, fuel and cost.
type Checks = (
    AdmissionPlugin,
    (BoundsPlugin, (LoopsPlugin, (FuelPlugin, CostPlugin))),
);

impl ComposeArgs {
    /// Answers a fresh chain of every plugin under this command's options.
    fn checks(&self) -> Checks {
        let (fuel, cost) = (self.fuel.into(), self.cost.into());
        let tail = (LoopsPlugin::default(), (fuel, cost));
        (AdmissionPlugin::default(), (BoundsPlugin, tail))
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
    let c = CFrontend::from(args.c_language.as_str());
    let mut stopped = false;
    stopped |=
        through(&mut facts, args, "c", || c.clone(), unit(&args.c_unit))?;
    let written = root.join(COMPOSE_WRITTEN);
    let container = match fs::read(&args.c_unit) {
        Ok(source) => c
            .translate(&source)
            .map(|program| ::polyasm_format::encode(&program))
            .map_err(|error| error.to_string()),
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
    let mut containers = unit(&poly).unwrap_or_default();
    if let Ok(mut held) = unit(&written) {
        containers.append(&mut held);
    }
    stopped |= through(
        &mut facts,
        args,
        "polyasm",
        PolyasmFrontend::default,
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
        CraneliftFrontend::default,
        units,
    )?;
    Ok(if stopped {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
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

/// Runs every unit through the frontend `frontend` builds, under the plugin
/// chain and each backend on the PolyASM machine, and answers whether any of
/// them stopped; units that stay unread stop the frontend by name.
fn through<F: Frontend>(
    facts: &mut Facts,
    args: &ComposeArgs,
    name: &str,
    frontend: impl Fn() -> F,
    units: io::Result<Vec<Unit>>,
) -> io::Result<bool> {
    let units = match units {
        Ok(units) => units,
        Err(error) => {
            facts.say(format!("compose_{name}_stop"), error)?;
            return Ok(true);
        }
    };
    let offers = [PolyasmMachine::default().capabilities()];
    let mut stopped = false;
    for unit in &units {
        let key = format!("compose_{name}_{}", unit.name);
        let checks = args.checks();
        let program =
            frontend().translate(&unit.source).and_then(|mut program| {
                checks.transform(&mut program, &offers)?;
                Ok(program)
            });
        if let Err(error) = program {
            stopped = true;
            facts.say(format!("{key}_stop"), error)?;
            continue;
        }
        let mut roles = Vec::new();
        checks.names(&mut |role| roles.push(role.to_owned()));
        facts.say(format!("{key}_plugins"), roles.join(","))?;
        let source = &unit.source;
        let answers = [
            ("aot", self::run(frontend(), args, AotBackend, source)),
            (
                "interpret",
                self::run(frontend(), args, InterpretBackend, source),
            ),
            ("jit", self::run(frontend(), args, JitBackend, source)),
        ];
        for (backend, answer) in answers {
            match answer {
                Ok(answer) => facts.say(format!("{key}_{backend}"), answer)?,
                Err(error) => {
                    stopped = true;
                    facts.say(format!("{key}_{backend}_stop"), error)?;
                }
            }
        }
    }
    Ok(stopped)
}

/// Runs `source` through the runtime of `frontend`, the plugin chain and
/// `backend` on a fresh PolyASM machine, and spells the artifact.
fn run<F: Frontend, B: Backend<Artifact: Debug>>(
    frontend: F,
    args: &ComposeArgs,
    backend: B,
    source: &[u8],
) -> Result<String> {
    let runtime = Runtime {
        frontend,
        plugin: args.checks(),
        backend,
        placement: (),
    };
    let artifact =
        runtime.run(source, &mut [&mut PolyasmMachine::default()])?;
    Ok(format!("{artifact:?}"))
}
