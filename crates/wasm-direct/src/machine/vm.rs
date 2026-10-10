//! The CLI owns selection; the machine-qemu crate owns process execution.

use super::*;
use polytime_machine_qemu::{
    Acceleration, Architecture, Boot, Command, Limits, Status, System, User,
};
use std::{
    ffi::{CString, OsString},
    num::{NonZeroU16, NonZeroU32},
};

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
enum Executor {
    #[default]
    QemuUser,
    QemuSystem,
    Native,
}
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, ValueEnum)]
enum BootKind {
    #[default]
    Kernel,
    Disk,
    Firmware,
}
#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// Execute a CPU image through QEMU or directly on the matching host.
    #[arg(long, value_enum)]
    machine_executor: Option<Executor>,
    /// Override the absolute QEMU executable path.
    #[arg(long, value_name = "PATH")]
    machine_runner: Option<PathBuf>,
    /// Dynamic loader and library root for QEMU user emulation.
    #[arg(long, value_name = "DIR")]
    machine_sysroot: Option<PathBuf>,
    /// Guest CPU model.
    #[arg(long)]
    machine_cpu: Option<String>,
    /// QEMU machine/board model for system emulation.
    #[arg(long)]
    machine_vm_board: Option<String>,
    /// QEMU kernel, disk or firmware boot method.
    #[arg(long, value_enum)]
    machine_boot: Option<BootKind>,
    /// Kernel command line for a system guest.
    #[arg(long)]
    machine_append: Option<String>,
    /// Initrd for a system kernel guest.
    #[arg(long, value_name = "FILE")]
    machine_initrd: Option<PathBuf>,
    /// Firmware selection, including none for a bare-metal virt board.
    #[arg(long)]
    machine_bios: Option<String>,
    /// Enable native semihosting for a bare-metal system guest.
    #[arg(long)]
    machine_semihosting: bool,
    /// Require KVM hardware acceleration for system emulation.
    #[arg(long)]
    machine_kvm: bool,
    /// System guest RAM in MiB.
    #[arg(long, default_value = "128")]
    machine_ram_mib: NonZeroU32,
    /// System guest CPU count.
    #[arg(long, default_value = "1")]
    machine_processors: NonZeroU16,
    /// Additional QEMU device, such as a passed-through PCI device.
    #[arg(long)]
    machine_device: Vec<String>,
    /// Guest argument (user mode) or QEMU argument (system mode).
    #[arg(long, allow_hyphen_values = true)]
    machine_arg: Vec<OsString>,
    /// One `NAME=VALUE` variable of the QEMU process environment.
    #[arg(long, value_name = "NAME=VALUE")]
    machine_env: Vec<OsString>,
    /// Bytes supplied on the process or system serial input.
    #[arg(long, value_name = "FILE")]
    machine_stdin: Option<PathBuf>,
    /// Save captured process or system serial output.
    #[arg(long, value_name = "FILE")]
    machine_stdout: Option<PathBuf>,
    /// Expected process exit status.
    #[arg(long, default_value_t = 0)]
    machine_expect_exit: u8,
    /// Deadline for one guest execution in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    machine_timeout_ms: u64,
}
pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub target: Target,
    pub samples: usize,
}
pub(super) struct Checking {
    pub target: Target,
    pub external_runner: bool,
}
impl Options {
    pub(super) fn check_linux_entry(&self) -> Result<()> {
        if self.machine_executor == Some(Executor::QemuSystem) {
            bail!(
                InvalidInput,
                "CPU .poly entries use Linux syscalls; select qemu-user or \
                 native"
            )
        }
        Ok(())
    }

    pub(super) fn check_stdout(&self, source: &Path) -> Result<()> {
        let Some(output) = &self.machine_stdout else {
            return Ok(());
        };
        let source_path = std::fs::canonicalize(source)?;
        if std::fs::canonicalize(output).is_ok_and(|path| path == source_path) {
            bail!(
                InvalidInput,
                "guest stdout names a file apart from its input"
            )
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let source_metadata = std::fs::metadata(source)?;
            if std::fs::metadata(output).is_ok_and(|metadata| {
                metadata.dev() == source_metadata.dev()
                    && metadata.ino() == source_metadata.ino()
            }) {
                bail!(
                    InvalidInput,
                    "guest stdout names a file apart from its input"
                )
            }
        }
        Ok(())
    }

    pub(super) fn check(&self, checking: Checking) -> Result<()> {
        let Checking {
            target,
            external_runner,
        } = checking;
        let configured = self.machine_executor.is_some()
            || self.machine_runner.is_some()
            || self.machine_sysroot.is_some()
            || self.machine_cpu.is_some()
            || self.machine_vm_board.is_some()
            || self.machine_boot.is_some()
            || self.machine_append.is_some()
            || self.machine_initrd.is_some()
            || self.machine_bios.is_some()
            || self.machine_semihosting
            || self.machine_kvm
            || self.machine_ram_mib.get() != 128
            || self.machine_processors.get() != 1
            || !self.machine_device.is_empty()
            || !self.machine_arg.is_empty()
            || !self.machine_env.is_empty()
            || self.machine_stdin.is_some()
            || self.machine_stdout.is_some()
            || self.machine_expect_exit != 0
            || self.machine_timeout_ms != 30_000;
        if configured && !target.cpu() && target != Target::Dpu {
            bail!(
                InvalidInput,
                "VM and CPU execution options require x86_64, aarch64, rv64 or \
                 dpu"
            )
        }
        if configured && external_runner {
            bail!(
                InvalidInput,
                "VM options and an external device runner exclude each other"
            )
        }
        if target == Target::Dpu
            && self.machine_executor == Some(Executor::QemuSystem)
        {
            bail!(
                InvalidInput,
                "the DPU entry image uses Linux syscalls; select qemu-user or \
                 native"
            )
        }
        if self.machine_timeout_ms == 0 {
            bail!(InvalidInput, "a guest deadline must be positive")
        }
        if self.machine_sysroot.is_some()
            && self.machine_executor.unwrap_or_default() != Executor::QemuUser
        {
            bail!(InvalidInput, "--machine-sysroot requires qemu-user")
        }
        if self
            .machine_boot
            .is_some_and(|boot| boot != BootKind::Kernel)
            && (self.machine_initrd.is_some() || self.machine_append.is_some())
        {
            bail!(
                InvalidInput,
                "initrd and kernel command line require kernel boot"
            )
        }
        if self.machine_executor.unwrap_or_default() != Executor::QemuSystem
            && (self.machine_vm_board.is_some()
                || self.machine_boot.is_some()
                || self.machine_append.is_some()
                || self.machine_initrd.is_some()
                || self.machine_bios.is_some()
                || self.machine_semihosting
                || self.machine_kvm
                || !self.machine_device.is_empty()
                || self.machine_ram_mib.get() != 128
                || self.machine_processors.get() != 1)
        {
            bail!(
                InvalidInput,
                "board and boot options require --machine-executor qemu-system"
            )
        }
        if self.machine_executor == Some(Executor::Native)
            && (self.machine_runner.is_some()
                || self.machine_cpu.is_some()
                || self.machine_sysroot.is_some())
        {
            bail!(
                InvalidInput,
                "native execution runs without QEMU selection options"
            )
        }
        Ok(())
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Execution {
            source,
            target,
            samples,
        } = execution;
        self.check_stdout(source)?;
        let architecture = match target {
            Target::X86_64 => Architecture::X86_64,
            Target::Aarch64 => Architecture::Aarch64,
            Target::Rv64 => Architecture::Riscv64,
            _ => bail!(InvalidInput, "no CPU architecture selected"),
        };
        let executor = self.machine_executor.unwrap_or_default();
        let source = std::fs::canonicalize(source)?;
        if executor != Executor::QemuSystem {
            check_elf(Elf {
                source: &source,
                target,
            })?;
        } else {
            check_system_image(&source)?;
        }
        if executor == Executor::Native {
            let native = match std::env::consts::ARCH {
                "x86_64" => Target::X86_64,
                "aarch64" => Target::Aarch64,
                "riscv64" => Target::Rv64,
                _ => bail!(Unsupported, "this host has no native CPU machine"),
            };
            if target != native {
                bail!(
                    InvalidInput,
                    "native execution requires the current host architecture"
                )
            }
        }
        let image = path(&source)?;
        let runner = self.machine_runner.as_deref().map(path).transpose()?;
        let sysroot = self.machine_sysroot.as_deref().map(path).transpose()?;
        let initrd = self.machine_initrd.as_deref().map(path).transpose()?;
        let cpu = self.machine_cpu.as_deref().map(string).transpose()?;
        let board = self.machine_vm_board.as_deref().map(string).transpose()?;
        let append = self.machine_append.as_deref().map(string).transpose()?;
        let bios = self.machine_bios.as_deref().map(string).transpose()?;
        let arguments = self
            .machine_arg
            .iter()
            .map(|argument| {
                CString::new(argument.as_encoded_bytes())
                    .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))
            })
            .collect::<Result<Vec<_>>>()?;
        let argument_refs =
            arguments.iter().map(CString::as_c_str).collect::<Vec<_>>();
        let devices = self
            .machine_device
            .iter()
            .map(|device| string(device))
            .collect::<Result<Vec<_>>>()?;
        let device_refs =
            devices.iter().map(CString::as_c_str).collect::<Vec<_>>();
        let input = self
            .machine_stdin
            .as_deref()
            .map(std::fs::read)
            .transpose()?
            .unwrap_or_default();
        let limits = Limits {
            timeout: std::time::Duration::from_millis(self.machine_timeout_ms),
            output_bytes: crate::consts::machine::vm::OUTPUT_BYTES,
        };
        let environment = self
            .machine_env
            .iter()
            .map(|variable| {
                CString::new(variable.as_encoded_bytes())
                    .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))
            })
            .collect::<Result<Vec<_>>>()?;
        let environment_refs = environment
            .iter()
            .map(CString::as_c_str)
            .collect::<Vec<_>>();
        let command = match executor {
            Executor::QemuUser => User {
                architecture,
                executable: runner.as_deref(),
                image: &image,
                arguments: &argument_refs,
                environment: &environment_refs,
                input: &input,
                sysroot: sysroot.as_deref(),
                cpu: cpu.as_deref(),
                limits,
            }
            .command(),
            Executor::QemuSystem => {
                let boot = match self.machine_boot.unwrap_or_default() {
                    BootKind::Kernel => Boot::Kernel {
                        image: &image,
                        initrd: initrd.as_deref(),
                        append: append.as_deref(),
                    },
                    BootKind::Disk => Boot::Disk { image: &image },
                    BootKind::Firmware => Boot::Firmware { image: &image },
                };
                System {
                    architecture,
                    executable: runner.as_deref(),
                    board: board.as_deref(),
                    cpu: cpu.as_deref(),
                    acceleration: if self.machine_kvm {
                        Acceleration::Kvm
                    } else {
                        Acceleration::Tcg
                    },
                    memory_mib: self.machine_ram_mib.get(),
                    processors: self.machine_processors.get(),
                    boot,
                    bios: bios.as_deref(),
                    semihosting: self.machine_semihosting,
                    devices: &device_refs,
                    arguments: &argument_refs,
                    environment: &environment_refs,
                    input: &input,
                    limits,
                }
                .command()?
            }
            Executor::Native => Command {
                executable: image,
                arguments,
                environment,
                input,
                limits,
            },
        };
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = std::time::Instant::now();
            let output = command.run()?;
            timings.push(started.elapsed().as_secs_f64() * 1_000_000_000.0);
            if output.status != Status::Exited(self.machine_expect_exit) {
                bail!(
                    InvalidData,
                    "guest ended with {:?}, expected exit {}: {}",
                    output.status,
                    self.machine_expect_exit,
                    String::from_utf8_lossy(&output.stderr)
                )
            }
            if let Some(path) = &self.machine_stdout {
                std::fs::write(path, &output.stdout)?;
            }
            ::wasm_direct_core::tracing::info!(
                machine = target.name(),
                ?executor,
                status = ?output.status,
                "CPU guest completed",
            );
        }
        Ok(timings)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    )))]
    pub(super) fn execute(
        &self,
        _execution: Execution<'_>,
    ) -> Result<Vec<f64>> {
        bail!(
            Unsupported,
            "the QEMU process transport requires a supported Linux host"
        )
    }
}
fn string(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| Error::from_kind(ErrorKind::InvalidInput))
}
fn path(value: &Path) -> Result<CString> {
    CString::new(value.as_os_str().as_encoded_bytes())
        .map_err(|_| Error::from_kind(ErrorKind::InvalidInput))
}
struct Elf<'a> {
    source: &'a Path,
    target: Target,
}
fn check_system_image(source: &Path) -> Result<()> {
    use std::io::Read;
    let mut identity = Vec::with_capacity(8);
    std::fs::File::open(source)?
        .take(8)
        .read_to_end(&mut identity)?;
    // Linux process images need a syscall provider. Their ELF identity must
    // survive renaming and artifact reuse; raw boot images have no ELF ABI.
    if identity.starts_with(b"\x7fELF") && identity.get(7) == Some(&3) {
        bail!(
            InvalidInput,
            "Linux ELF entries use Linux syscalls; select qemu-user or native"
        )
    }
    Ok(())
}
fn check_elf(elf: Elf<'_>) -> Result<()> {
    use std::io::Read;
    let mut header = [0; 64];
    std::fs::File::open(elf.source)?.read_exact(&mut header)?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        bail!(
            InvalidInput,
            "CPU execution requires a little-endian 64-bit ELF executable"
        )
    }
    let version = u32::from_le_bytes(header[20..24].try_into().unwrap());
    let header_bytes = u16::from_le_bytes([header[52], header[53]]);
    if header[6] != 1 || version != 1 || header_bytes != 64 {
        bail!(InvalidInput, "CPU ELF header version or size is invalid")
    }
    // ET_EXEC and ET_DYN cover fixed-address and position-independent
    // process images, the two kinds that carry an entry.
    let kind = u16::from_le_bytes([header[16], header[17]]);
    if !matches!(kind, 2 | 3) {
        bail!(
            InvalidInput,
            "CPU ELF input names an executable or shared image"
        )
    }
    let machine = u16::from_le_bytes([header[18], header[19]]);
    let expected = match elf.target {
        Target::X86_64 => 62,
        Target::Aarch64 => 183,
        Target::Rv64 => 243,
        _ => bail!(InvalidInput, "no ELF CPU architecture selected"),
    };
    if machine != expected {
        bail!(
            InvalidInput,
            "ELF machine {machine} differs from {}",
            elf.target.name()
        )
    }
    Ok(())
}
