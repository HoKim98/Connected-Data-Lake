//! Builds and boots the RNGD driver this example carries.
//!
//! The driver has two halves that two compilers build. `cargo` builds
//! `guest/src/*.rs` for `x86_64-unknown-none` as a freestanding archive, and
//! Ubuntu's `rustc 1.91.1` builds `guest/src/kmod/*.rs` against the kernel
//! module tree. This runner drives both halves and the guest that loads the
//! result.
//!
//! Every artifact this runner writes lands under `--work-dir`, outside the
//! source tree, including the kbuild `Makefile` and the module sources kbuild
//! compiles. The example carries no shell and no makefile of its own.
//!
//! The commands are `toolchain`, `shim`, `module`, `build`, `vm` and
//! `report`. `build` runs the first three, which is what the default run
//! does. `vm` boots a QEMU guest and loads the module there, because a
//! module load on the build host collides with whatever else that host
//! carries.

mod kbuild;
mod provenance;
mod report;
mod shim;
mod toolchain;
mod vm;

use core::fmt::{self, Display};
use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

use clap::{Parser, Subcommand};

/// The repository this example sits in, as the build recorded it.
const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");

/// A refusal naming what was attempted and what answered.
#[derive(Clone, Debug)]
pub struct Refusal {
    message: String,
}

impl Refusal {
    /// Names a refusal.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// The answer shape every command carries.
pub type Outcome<T> = Result<T, Refusal>;

/// The paths every command shares.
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
    /// Selected kernel driver sources, relative to the repository when needed.
    pub module_source: Option<PathBuf>,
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
        match &self.module_source {
            Some(path) if path.is_absolute() => path.clone(),
            Some(path) => self.repository.join(path),
            None => self.guest().join("src/kmod"),
        }
    }

    /// The directory the unpacked kernel toolchain lands in.
    pub fn toolchain(&self) -> PathBuf {
        self.work.join("toolchain")
    }

    /// The private objtree mirror kbuild is invoked against.
    pub fn mirror(&self) -> PathBuf {
        self.toolchain().join(format!("kbuild-{}", self.release))
    }

    /// The kernel's own rustc, unpacked beside the kernel Rust libraries.
    pub fn kernel_rustc(&self) -> PathBuf {
        self.toolchain()
            .join("rustc191/usr/lib/rust-1.91/bin/rustc")
    }

    /// The shared libraries the kernel's own rustc loads.
    pub fn kernel_rustc_libraries(&self) -> Vec<PathBuf> {
        let root = self.toolchain().join("rustc191");
        vec![
            root.join("usr/lib/rust-1.91/lib"),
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

    /// Selects the maintained kernel driver source directory.
    #[arg(long, global = true)]
    module_source: Option<PathBuf>,

    /// The directory every generated artifact lands in.
    #[arg(
        long,
        global = true,
        default_value = "/mnt/build/polytime-npu-work/furiosa-npu-driver-rngd"
    )]
    work_dir: PathBuf,

    /// The cargo target directory.
    ///
    /// The freestanding build takes a directory of its own beneath this one,
    /// named after the work directory, because the fold removes that
    /// directory before every build and two work directories must not remove
    /// each other's.
    #[arg(
        long,
        global = true,
        default_value = "/mnt/build/polytime-npu-work/target"
    )]
    target_dir: PathBuf,

    /// The kernel release the module is built against.
    #[arg(long, global = true, default_value = "7.0.0-30-generic")]
    kernel_release: String,

    /// The kernel image the guest boots.
    #[arg(
        long,
        global = true,
        default_value = "/mnt/build/polytime-npu-work/vmlinuz-7.0.0-30-generic"
    )]
    kernel_image: PathBuf,

    /// The static shell the guest root carries.
    #[arg(long, global = true, default_value = "/usr/bin/busybox")]
    busybox: PathBuf,

    /// The seconds a guest run is given before it is stopped.
    #[arg(long, global = true, default_value_t = 900)]
    timeout: u64,

    /// One command the guest runs, repeatable, in the order it is given.
    ///
    /// Each command is written to its own file inside the guest and run by
    /// its own shell, and its output is delimited in the console log by the
    /// index this option's order gives it.
    #[arg(long = "guest-command", global = true, value_name = "COMMAND")]
    guest_commands: Vec<String>,

    /// One extra file or directory the initramfs carries, repeatable.
    ///
    /// The value is `HOST` or `HOST:GUEST`. A directory is copied whole with
    /// its symbolic links kept, and every library a copied binary names is
    /// copied beside it with its loader.
    #[arg(long = "guest-file", global = true, value_name = "HOST[:GUEST]")]
    guest_files: Vec<String>,

    /// Pass an RNGD PCI function already owned by vfio-pci into the VM.
    ///
    /// The runner reads host PCI identity and driver ownership, then boots a
    /// KVM guest. It never changes the host function's driver binding.
    #[arg(long = "vfio-pci", global = true, value_name = "DDDD:BB:SS.F")]
    vfio_pci: Vec<String>,

    /// The seconds one guest command is given before it is killed.
    #[arg(long, global = true, default_value_t = 120)]
    command_timeout: u64,

    /// Guest RAM in MiB; large staged executables can require more than the
    /// default derived from the initramfs size.
    #[arg(long = "guest-memory-mib", global = true, value_name = "MIB")]
    guest_memory_mib: Option<usize>,

    /// Builds the module before the guest boots, rather than refusing a
    /// module older than its sources.
    #[arg(long, global = true)]
    build_module: bool,

    /// Exact SHA-256 of a module built and verified on another machine.
    ///
    /// This carries a reviewed .ko into an isolated VM host that has no
    /// workspace checkout. The runner checks the bytes and kernel vermagic.
    #[arg(long, global = true, value_name = "SHA256")]
    module_sha256: Option<String>,

    /// One module parameter the guest's `insmod` line carries, repeatable.
    ///
    /// The value is `NAME=VALUE`, and the parameters reach `insmod` as words
    /// after the module, in the order this option gives them. The module's
    /// own `functions=N` is the one this driver reads: it creates N
    /// management devices with no function behind them, which is what a guest
    /// carrying no RNGD card has to read the management surface with.
    #[arg(long = "module-parameter", global = true, value_name = "NAME=VALUE")]
    module_parameters: Vec<String>,

    /// Boots a guest that carries no module at all.
    ///
    /// The guest then loads nothing, unloads nothing and prints no module
    /// marker, so a run of guest commands that needs no driver says nothing
    /// about one.
    #[arg(long, global = true)]
    no_module: bool,

    #[command(subcommand)]
    command: Option<Work>,
}

/// One unit of work this runner performs.
#[derive(Clone, Copy, Debug, Subcommand)]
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
    /// Tests the folded object and the module a work directory carries.
    Verify,
    /// Prints one row per driver function with the level it reached.
    Report,
}

fn main() -> ExitCode {
    let arguments = Arguments::parse();
    // The repository is canonical here, so every path a refusal names is one
    // a reader can open rather than one that walks back out of this crate.
    let repository = arguments
        .repository
        .canonicalize()
        .unwrap_or_else(|_| arguments.repository.clone());
    let layout = Layout {
        repository,
        work: arguments.work_dir.clone(),
        target: arguments.target_dir.clone(),
        release: arguments.kernel_release.clone(),
        module_source: arguments.module_source.clone(),
    };
    let answer = match arguments.command.unwrap_or(Work::Build) {
        Work::Toolchain => toolchain::prepare(&layout).map(|_| ()),
        Work::Shim => shim::fold(&layout).map(|_| ()),
        Work::Module => kbuild::build(&layout).map(|_| ()),
        Work::Build => build(&layout),
        Work::Vm => guest(&layout, &arguments),
        Work::Verify => verify(&layout),
        Work::Report => report::print(&layout),
    };
    match answer {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            eprintln!("refused: {refusal}");
            ExitCode::FAILURE
        }
    }
}

/// Boots one guest, building the module first when that was asked for.
///
/// A guest that loads a module surveys the folded object that module was
/// linked from first. `vm` reads the module itself — its modification time
/// against the sources, and the digest it carries against the inputs on disk
/// — and neither of those reads the object's own provenance, so without this
/// a module folded from content the tree no longer carries boots and supplies
/// evidence. A guest asked for with `--no-module` loads nothing and is asked
/// nothing.
fn guest(layout: &Layout, arguments: &Arguments) -> Outcome<()> {
    if arguments.module_sha256.is_some() && arguments.build_module {
        return Err(Refusal::new(
            "--module-sha256 and --build-module describe two module sources",
        ));
    }
    if arguments.module_sha256.is_some() && arguments.no_module {
        return Err(Refusal::new(
            "--module-sha256 requires a VM run that loads the module",
        ));
    }
    if arguments.build_module {
        build(layout)?;
    }
    if !arguments.no_module && arguments.module_sha256.is_none() {
        shim::survey(layout)?;
    }
    let request = vm::Request {
        kernel: arguments.kernel_image.clone(),
        busybox: arguments.busybox.clone(),
        timeout: arguments.timeout,
        command_timeout: arguments.command_timeout,
        guest_memory_mib: arguments.guest_memory_mib,
        commands: arguments.guest_commands.clone(),
        files: arguments.guest_files.clone(),
        vfio_pci: arguments.vfio_pci.clone(),
        module: !arguments.no_module,
        module_sha256: arguments.module_sha256.clone(),
        parameters: arguments.module_parameters.clone(),
    };
    vm::boot(layout, &request).map(|_| ())
}

/// Tests what a work directory carries, building nothing.
///
/// Three tests stand between a work directory and evidence, and each of them
/// answers a way a module reached a guest while saying nothing true about the
/// tree: a folded object carrying core's own code generation unit, a folded
/// object older than the names the kernel half declares, and a module built
/// from inputs other than the ones on disk now.
fn verify(layout: &Layout) -> Outcome<()> {
    shim::survey(layout)?;
    kbuild::declared(layout)?;
    provenance::verify(layout, &layout.object())
}

/// Runs every build step in order.
fn build(layout: &Layout) -> Outcome<()> {
    toolchain::prepare(layout)?;
    shim::fold(layout)?;
    let object = kbuild::build(layout)?;
    println!("module: {}", object.display());
    Ok(())
}

/// Runs one command, printing it and its output, and answers that output.
///
/// A non-zero status is a refusal carrying the whole output, so no caller
/// reads a failed step as a finished one.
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
        Err(Refusal::new(format!("{line}\n{output}")))
    }
}

/// Runs one command and answers whether it succeeded and what it printed.
///
/// A non-zero status is data here rather than a refusal, so a caller that
/// must keep the output of a command it expected to fail, such as a guest
/// stopped by its own bound, still has that output to write down.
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

/// Runs one command, printing it but not its output.
///
/// A listing of many thousands of lines is read rather than shown, and a
/// refusal still carries the whole output so a failure is never silent.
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
        Err(Refusal::new(format!("{line}\n{output}")))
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
    println!("{line}");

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
            return Err(Refusal::new(format!("{line}\n{source}")));
        }
    };
    let mut output = String::from_utf8_lossy(&finished.stdout).into_owned();
    output.push_str(&String::from_utf8_lossy(&finished.stderr));
    if show {
        print!("{output}");
    }
    let line = format!("{line}\nexit {:?}", finished.status.code());
    Ok((finished.status.success(), output, line))
}

/// Makes a directory and every parent it needs.
pub fn make_directory(path: &Path) -> Outcome<()> {
    std::fs::create_dir_all(path)
        .map_err(|source| Refusal::new(format!("{}: {source}", path.display())))
}

/// Writes a file, making every directory it needs.
pub fn write_file(path: &Path, contents: &str) -> Outcome<()> {
    if let Some(parent) = path.parent() {
        make_directory(parent)?;
    }
    std::fs::write(path, contents)
        .map_err(|source| Refusal::new(format!("{}: {source}", path.display())))
}

/// Copies a file, making every directory it needs.
pub fn copy_file(from: &Path, to: &Path) -> Outcome<()> {
    if let Some(parent) = to.parent() {
        make_directory(parent)?;
    }
    std::fs::copy(from, to).map(|_| ()).map_err(|source| {
        Refusal::new(format!(
            "{} -> {}: {source}",
            from.display(),
            to.display()
        ))
    })
}
