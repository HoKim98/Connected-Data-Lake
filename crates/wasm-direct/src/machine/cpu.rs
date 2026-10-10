//! CPU compilation belongs to machine-host; execution belongs to machine-qemu.

use super::*;
use polytime_machine_host::executable::{Architecture, Build};

#[derive(Copy, Clone)]
pub(super) struct Inputs<'a> {
    pub(super) packet: &'a packet::Options,
    pub(super) registers: &'a [RegisterValue],
}

pub(super) struct Building<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub target: Target,
    pub entry: Option<u32>,
    pub inputs: Inputs<'a>,
}
pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub target: Target,
    pub samples: usize,
    pub entry: Option<u32>,
    pub vm: &'a vm::Options,
    pub inputs: Inputs<'a>,
}
struct Compiling<'a> {
    source: &'a Path,
    target: Target,
    entry: Option<u32>,
    inputs: Inputs<'a>,
}
fn compile(compiling: Compiling<'_>) -> Result<Vec<u8>> {
    let Compiling {
        source,
        target,
        entry,
        inputs,
    } = compiling;
    if source
        .extension()
        .is_none_or(|extension| extension != "poly")
    {
        bail!(InvalidInput, "CPU compilation requires a .poly container")
    }
    let architecture = match target {
        Target::X86_64 => Architecture::X86_64,
        Target::Aarch64 => Architecture::Aarch64,
        Target::Rv64 => Architecture::Riscv64,
        _ => bail!(InvalidInput, "no CPU instruction set selected"),
    };
    let read = std::fs::read(source)?;
    let container = match polyasm_format::port::port(&read, target.width()) {
        Ok(container) => container,
        Err(error) => bail!(
            InvalidData,
            "porting the image to a {}-bit CPU answered {error}",
            u8::from(target.width())
        ),
    };
    let build = Build {
        container,
        architecture,
        entry,
    };
    let Some(bytes) = inputs.packet.read()? else {
        if !inputs.registers.is_empty() {
            bail!(
                InvalidInput,
                "CPU initial registers require a packet invocation"
            )
        }
        return build.build();
    };
    let registers: Vec<_> = inputs
        .registers
        .iter()
        .map(|value| (value.register, value.value))
        .collect();
    build.with_packet(polytime_machine_host::executable::PacketInput {
        context: inputs.packet.context(&bytes),
        registers: &registers,
    })
}
pub(super) fn build(building: Building<'_>) -> Result<()> {
    let Building {
        source,
        output,
        target,
        entry,
        inputs,
    } = building;
    for source in [Some(source), inputs.packet.source()].into_iter().flatten() {
        let source_path = std::fs::canonicalize(source)?;
        if std::fs::canonicalize(output).is_ok_and(|path| path == source_path) {
            bail!(InvalidInput, "CPU output names a file apart from its input")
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
                    "CPU output names a file apart from its input"
                )
            }
        }
    }
    let image = compile(Compiling {
        source,
        target,
        entry,
        inputs,
    })?;
    std::fs::write(output, image)?;
    executable(output)?;
    ::wasm_direct_core::tracing::info!(
        machine = target.name(),
        output = %output.display(),
        "compiled standalone CPU executable",
    );
    Ok(())
}
pub(super) fn execute(execution: Execution<'_>) -> Result<Vec<f64>> {
    let Execution {
        source,
        target,
        samples,
        entry,
        vm,
        inputs,
    } = execution;
    vm.check_stdout(source)?;
    if let Some(packet) = inputs.packet.source() {
        vm.check_stdout(packet)?;
    }
    if source
        .extension()
        .is_some_and(|extension| extension == "poly")
    {
        vm.check_linux_entry()?;
        let temporary = tempfile::tempdir()?;
        let output = temporary.path().join("guest.elf");
        build(Building {
            source,
            output: &output,
            target,
            entry,
            inputs,
        })?;
        vm.execute(vm::Execution {
            source: &output,
            target,
            samples,
        })
    } else {
        if inputs.packet.input_selected() || !inputs.registers.is_empty() {
            bail!(
                InvalidInput,
                "CPU packet inputs are bound when the ELF is built"
            )
        }
        if entry.is_some() {
            bail!(
                InvalidInput,
                "--machine-record selects a .poly entry before CPU compilation"
            )
        }
        vm.execute(vm::Execution {
            source,
            target,
            samples,
        })
    }
}

cfg_select! {
    unix => {
        /// Marks `path` executable by its owner, group and others.
        fn executable(path: &Path) -> Result<()> {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(0o755),
            )?;
            Ok(())
        }
    }
    _ => {
        /// Leaves `path` as it is: the file system holds no mode bits.
        fn executable(_path: &Path) -> Result<()> {
            Ok(())
        }
    }
}
