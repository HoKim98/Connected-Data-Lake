//! Builds and boots the RNGD driver this example carries.
//!
//! The driver has two halves that two compilers build. `cargo` builds
//! `guest/src/*.rs` for `x86_64-unknown-none` as a freestanding archive, and
//! the Ubuntu rustc that built the kernel builds `guest/src/kmod/*.rs` against
//! the kernel module tree. This runner drives both halves and the guest that
//! loads the result.
//!
//! The generated module sources and kbuild files live under `--work-dir`,
//! separate from the source inputs.
//!
//! The commands are `toolchain`, `shim`, `module`, `build`, `vm`,
//! `experiment`, `discover`, `inspect` and `plan`. `build` runs the first
//! three, which is what the default run does. `vm` boots a QEMU guest and
//! loads the module there, so a module load leaves the build host as it
//! stands. `experiment` is every measurement on the NPU node: the arm a goal
//! names against the official arm on leased cards, answers compared bit for
//! bit (`--goal`, `--npus`, `--available`). `discover` lists the functions
//! of an accelerator class as polylogy surveys them, `inspect` prints an
//! FXB's EDF records, and `plan` compiles a guest's stages through a gateway
//! on this machine, or reads the gateway logs of goal-2 and goal-3 blocks,
//! and reports each stage's command schedules.

mod consts;
mod experiment;
mod inspect;
mod kbuild;
mod plan;
mod shim;
mod toolchain;
mod vm;

use core::fmt::{self, Display};
use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use clap::{Parser, Subcommand};

use self::consts::REPOSITORY;

/// A fault naming what was attempted and what answered.
#[derive(Clone, Debug)]
pub struct Fault {
    message: String,
}

impl Fault {
    /// Names a fault.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// The answer shape every command carries.
pub type Outcome<T> = Result<T, Fault>;

/// The paths and settings every command shares.
#[derive(Clone, Debug)]
pub struct Layout {
    /// The repository root.
    pub repository: PathBuf,
    /// The directory every generated artifact lands in.
    pub work: PathBuf,
    /// The cargo target directory, private to this work.
    pub target: PathBuf,
    /// The kernel release the module is built against.
    pub release: String,
    /// The `major.minor` series of the rustc that built the kernel objects.
    pub rust: String,
    /// The C compiler that built the kernel objects.
    pub cc: String,
    /// The parallel jobs every cargo build takes.
    pub jobs: usize,
}

impl Layout {
    /// The example directory inside the repository.
    pub fn example(&self) -> PathBuf {
        self.repository.join("examples/furiosa-npu-driver-rngd")
    }

    /// The freestanding half of the driver.
    pub fn guest(&self) -> PathBuf {
        self.example().join("guest")
    }

    /// The kernel half of the driver, as the repository carries it.
    pub fn kmod(&self) -> PathBuf {
        self.guest().join("src/kmod")
    }

    /// The directory the unpacked kernel toolchain lands in.
    pub fn toolchain(&self) -> PathBuf {
        self.work.join("toolchain")
    }

    /// The private objtree mirror kbuild runs against.
    pub fn mirror(&self) -> PathBuf {
        self.toolchain().join(format!("kbuild-{}", self.release))
    }

    /// The directory the packages of the kernel's own rustc unpack into.
    pub fn kernel_rustc_root(&self) -> PathBuf {
        self.toolchain().join(format!("rustc-{}", self.rust))
    }

    /// The kernel's own rustc, unpacked beside the kernel Rust libraries.
    pub fn kernel_rustc(&self) -> PathBuf {
        self.kernel_rustc_root()
            .join(format!("usr/lib/rust-{}/bin/rustc", self.rust))
    }

    /// The shared libraries the kernel's own rustc loads.
    pub fn kernel_rustc_libraries(&self) -> Vec<PathBuf> {
        let root = self.kernel_rustc_root();
        vec![
            root.join(format!("usr/lib/rust-{}/lib", self.rust)),
            root.join("usr/lib/x86_64-linux-gnu"),
        ]
    }

    /// The directory kbuild compiles the module in.
    pub fn module(&self) -> PathBuf {
        self.work.join("module")
    }

    /// The module kbuild produces.
    pub fn object(&self) -> PathBuf {
        self.module().join("furiosa_rngd.ko")
    }

    /// The relocatable object the freestanding half folds into.
    pub fn archive_object(&self) -> PathBuf {
        self.module().join("wdcshim.o")
    }

    /// The directory the guest run writes its log to.
    pub fn guest_run(&self) -> PathBuf {
        self.work.join("guest")
    }
}

/// Builds and boots the RNGD driver this example carries.
#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
struct Arguments {
    /// The repository root the sources are read from.
    #[arg(long, global = true, default_value = REPOSITORY)]
    repository: PathBuf,

    /// The directory every generated artifact lands in.
    #[arg(long, global = true, env = "RNGD_WORK_DIR")]
    work_dir: Option<PathBuf>,

    /// The cargo target directory.
    ///
    /// The freestanding build takes a directory of its own beneath this one,
    /// named after the work directory, because the fold clears that
    /// directory before every build and each work directory keeps its own.
    #[arg(long, global = true, env = "CARGO_TARGET_DIR")]
    target_dir: Option<PathBuf>,

    /// The parallel jobs every cargo build takes.
    #[arg(long, global = true, default_value_t = 8)]
    jobs: usize,

    /// The kernel release the module is built against.
    #[arg(long, global = true, env = "RNGD_KERNEL_RELEASE")]
    kernel_release: Option<String>,

    /// The kernel image the guest boots.
    #[arg(long, global = true, env = "RNGD_KERNEL_IMAGE")]
    kernel_image: Option<PathBuf>,

    /// The static shell the guest root carries.
    #[arg(long, global = true, env = "RNGD_BUSYBOX")]
    busybox: Option<PathBuf>,

    /// The seconds a guest run takes before it stops.
    #[arg(long, global = true, default_value_t = 900)]
    timeout: u64,

    /// One command the guest runs, repeatable, in the order it is given.
    ///
    /// Each command lands in its own file inside the guest and runs in its
    /// own shell, and the console log delimits its output by the index this
    /// option's order gives it.
    #[arg(long = "guest-command", global = true, value_name = "COMMAND")]
    guest_commands: Vec<String>,

    /// One extra file or directory the initramfs carries, repeatable.
    ///
    /// The value is `HOST` or `HOST:GUEST`. A directory lands whole with its
    /// symbolic links kept, and every library a copied binary names lands
    /// beside it with its loader.
    #[arg(long = "guest-file", global = true, value_name = "HOST[:GUEST]")]
    guest_files: Vec<String>,

    /// An RNGD PCI function vfio-pci owns, passed into the VM.
    ///
    /// The host function keeps its driver binding: the VM takes the function
    /// through the binding vfio-pci already holds.
    #[arg(long = "vfio-pci", global = true, value_name = "DDDD:BB:SS.F")]
    vfio_pci: Vec<String>,

    /// The seconds one guest command takes before it is killed.
    #[arg(long, global = true, default_value_t = 120)]
    command_timeout: u64,

    /// Guest RAM in MiB; large staged executables take more than the default
    /// derived from the initramfs size.
    #[arg(long = "guest-memory-mib", global = true, value_name = "MIB")]
    guest_memory_mib: Option<usize>,

    /// Builds the module before the guest boots.
    #[arg(long, global = true)]
    build_module: bool,

    /// One module parameter the guest's `insmod` line carries, repeatable.
    ///
    /// The value is `NAME=VALUE`, and the parameters reach `insmod` as words
    /// after the module, in the order this option gives them. The module's
    /// own `functions=N` creates N management devices with an empty function
    /// behind each, which serves the management surface to a guest that
    /// carries zero RNGD cards.
    #[arg(long = "module-parameter", global = true, value_name = "NAME=VALUE")]
    module_parameters: Vec<String>,

    /// Boots a guest that carries zero modules.
    ///
    /// The guest then loads and unloads nothing and prints zero module
    /// markers, so a run of guest commands stands apart from any driver.
    #[arg(long, global = true)]
    no_module: bool,

    /// Log level and export of every event the runner records.
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,

    #[command(subcommand)]
    command: Option<Work>,
}

/// One unit of work this runner performs.
#[derive(Clone, Debug, Subcommand)]
enum Work {
    /// Unpacks the kernel rustc and builds the private objtree mirror.
    Toolchain,
    /// Builds the freestanding archive and folds it into one object.
    Shim,
    /// Writes the kbuild inputs and builds the module.
    Module,
    /// Runs the toolchain, shim and module steps in order.
    Build,
    /// Boots a guest and loads the module there.
    Vm,
    /// One experiment on the NPU node: the goal's arm against the official
    /// arm on the same cards, answers compared bit for bit.
    Experiment(Box<experiment::Experiment>),
    /// Runs prepared experiments together under one node hardware lock.
    Batch(experiment::Batch),
    /// Lists the functions of an accelerator class as polylogy surveys
    /// them on a machine.
    Discover(experiment::Discover),
    /// Prints the EDF records of an FXB as a tree of paths.
    Inspect(inspect::Inspect),
    /// Reports each stage's command schedules (clusters, steps, batches,
    /// commands, cells, run-time fields and text bytes) from gateway logs,
    /// or compiles a guest's stages through a gateway on this machine.
    Plan(plan::Plan),
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    ::wasm_direct_core::edma::EDMABuilder::observe(
        arguments.runtime.edma.openark.clone(),
    );
    match dispatch(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(fault) => {
            ::wasm_direct_core::tracing::error!("{fault}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(arguments: &Arguments) -> Outcome<()> {
    let command = arguments.command.clone().unwrap_or(Work::Build);
    let command = match command {
        Work::Batch(arguments) => return experiment::batch(&arguments),
        Work::Discover(arguments) => return experiment::discover(&arguments),
        Work::Inspect(arguments) => return inspect::inspect(&arguments),
        Work::Experiment(arguments)
            if arguments.role != experiment::Role::Local =>
        {
            return experiment::worker(&arguments);
        }
        command => command,
    };
    // The repository is canonical here, so every path a fault names is one
    // a reader opens directly.
    let repository = arguments
        .repository
        .canonicalize()
        .unwrap_or_else(|_| arguments.repository.clone());
    let release = match &arguments.kernel_release {
        Some(release) => release.clone(),
        None => {
            let release =
                capture(Path::new("uname"), &["-r".into()], None, &[])?;
            let release = release.trim();
            if release.is_empty() {
                return Err(Fault::new(
                    "uname returned an empty kernel release",
                ));
            }
            release.to_owned()
        }
    };
    let (rust, cc) = toolchain::identity(&release);
    let target = arguments
        .target_dir
        .clone()
        .unwrap_or_else(|| repository.join("target"));
    let work = arguments
        .work_dir
        .clone()
        .unwrap_or_else(|| target.join("furiosa-npu-driver-rngd"));
    let layout = Layout {
        repository,
        work,
        target,
        release,
        rust,
        cc,
        jobs: arguments.jobs,
    };
    match command {
        Work::Toolchain => toolchain::prepare(&layout).map(|_| ()),
        Work::Shim => shim::fold(&layout).map(|_| ()),
        Work::Module => kbuild::build(&layout).map(|_| ()),
        Work::Build => build(&layout),
        Work::Vm => guest(&layout, arguments),
        Work::Experiment(experiment) => experiment::local(&layout, &experiment),
        Work::Plan(arguments) => plan::plan(&layout, &arguments),
        Work::Batch(_) | Work::Discover(_) | Work::Inspect(_) => unreachable!(),
    }
}

/// Boots one guest, building the module first when requested.
fn guest(layout: &Layout, arguments: &Arguments) -> Outcome<()> {
    let kernel = arguments.kernel_image.clone().unwrap_or_else(|| {
        Path::new("/boot").join(format!("vmlinuz-{}", layout.release))
    });
    let busybox = busybox(arguments.busybox.as_deref())?;
    if arguments.build_module {
        build(layout)?;
    }
    let request = vm::Request {
        kernel,
        busybox,
        timeout: arguments.timeout,
        command_timeout: arguments.command_timeout,
        guest_memory_mib: arguments.guest_memory_mib,
        commands: arguments.guest_commands.clone(),
        files: arguments.guest_files.clone(),
        vfio_pci: arguments.vfio_pci.clone(),
        module: !arguments.no_module,
        parameters: arguments.module_parameters.clone(),
    };
    vm::boot(layout, &request).map(|_| ())
}

fn busybox(configured: Option<&Path>) -> Outcome<PathBuf> {
    if let Some(path) = configured {
        return Ok(path.to_path_buf());
    }
    let discovered = capture(
        Path::new("sh"),
        &["-c".into(), "command -v busybox".into()],
        None,
        &[],
    )?;
    let path = Path::new(discovered.trim());
    path.canonicalize()
        .map_err(|error| Fault::new(format!("BusyBox path: {error}")))
}

/// Runs every build step in order.
fn build(layout: &Layout) -> Outcome<()> {
    toolchain::prepare(layout)?;
    shim::fold(layout)?;
    let object = kbuild::build(layout)?;
    ::wasm_direct_core::tracing::info!(
        module = %object.display(),
        "the module stands",
    );
    Ok(())
}

/// Runs one command, logging it and its output, and answers that output.
///
/// A non-zero status is a fault carrying the whole output, so every caller
/// reads a failed step as a failed one.
pub fn run(
    program: &Path,
    arguments: &[String],
    directory: Option<&Path>,
    variables: &[(String, String)],
) -> Outcome<String> {
    let (finished, output, line) =
        execute(program, arguments, directory, variables, true)?;
    if finished {
        Ok(output)
    } else {
        Err(Fault::new(format!("{line}\n{output}")))
    }
}

/// Runs one command and answers whether it succeeded and what it printed.
///
/// A non-zero status is data here, so a caller keeps the output of a command
/// it expects to fail, such as a guest its own bound stops.
pub fn tolerate(
    program: &Path,
    arguments: &[String],
    directory: Option<&Path>,
    variables: &[(String, String)],
) -> Outcome<(bool, String)> {
    let (finished, output, _) =
        execute(program, arguments, directory, variables, true)?;
    Ok((finished, output))
}

/// Runs one command, logging the command line alone.
///
/// A listing of many thousands of lines is read here, and a fault still
/// carries the whole output.
pub fn capture(
    program: &Path,
    arguments: &[String],
    directory: Option<&Path>,
    variables: &[(String, String)],
) -> Outcome<String> {
    let (finished, output, line) =
        execute(program, arguments, directory, variables, false)?;
    if finished {
        Ok(output)
    } else {
        Err(Fault::new(format!("{line}\n{output}")))
    }
}

/// Runs one command and answers its status, its output and the line it was.
fn execute(
    program: &Path,
    arguments: &[String],
    directory: Option<&Path>,
    variables: &[(String, String)],
    show: bool,
) -> Outcome<(bool, String, String)> {
    let mut line = String::from("$ ");
    for (name, value) in variables {
        line.push_str(&format!("{name}={value} "));
    }
    line.push_str(&program.display().to_string());
    for argument in arguments {
        line.push(' ');
        line.push_str(argument);
    }
    ::wasm_direct_core::tracing::info!("{line}");

    let mut command = Command::new(program);
    command.args(arguments);
    command.stdin(Stdio::null());
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    for (name, value) in variables {
        command.env(name, value);
    }
    let finished = match command.output() {
        Ok(finished) => finished,
        Err(source) => {
            return Err(Fault::new(format!("{line}\n{source}")));
        }
    };
    let mut output = String::from_utf8_lossy(&finished.stdout).into_owned();
    output.push_str(&String::from_utf8_lossy(&finished.stderr));
    if show && !output.is_empty() {
        ::wasm_direct_core::tracing::info!("{output}");
    }
    let line = format!("{line}\nexit {:?}", finished.status.code());
    Ok((finished.status.success(), output, line))
}

/// Makes a directory and every parent it needs.
pub fn make_directory(path: &Path) -> Outcome<()> {
    std::fs::create_dir_all(path)
        .map_err(|source| Fault::new(format!("{}: {source}", path.display())))
}

/// Writes a file, making every directory it needs.
pub fn write_file(path: &Path, contents: &str) -> Outcome<()> {
    if let Some(parent) = path.parent() {
        make_directory(parent)?;
    }
    std::fs::write(path, contents)
        .map_err(|source| Fault::new(format!("{}: {source}", path.display())))
}

/// Copies a file, making every directory it needs.
pub fn copy_file(from: &Path, to: &Path) -> Outcome<()> {
    if let Some(parent) = to.parent() {
        make_directory(parent)?;
    }
    std::fs::copy(from, to).map(|_| ()).map_err(|source| {
        Fault::new(format!("{} -> {}: {source}", from.display(), to.display()))
    })
}
