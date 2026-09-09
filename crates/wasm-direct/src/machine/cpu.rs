//! CPU compilation belongs to machine-host; execution belongs to machine-qemu.

use super::*;
use polytime_machine_host::executable::{Architecture, Build};

pub(super) struct Building<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub target: Target,
    pub entry: Option<u32>,
}
pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub target: Target,
    pub samples: usize,
    pub entry: Option<u32>,
    pub vm: &'a vm::Options,
}
struct Compiling<'a> {
    source: &'a Path,
    target: Target,
    entry: Option<u32>,
}
fn compile(compiling: Compiling<'_>) -> Result<Vec<u8>> {
    let Compiling {
        source,
        target,
        entry,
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
    Build {
        container: &std::fs::read(source)?,
        architecture,
        entry,
    }
    .build()
}
pub(super) fn build(building: Building<'_>) -> Result<()> {
    let Building {
        source,
        output,
        target,
        entry,
    } = building;
    let source_path = std::fs::canonicalize(source)?;
    if std::fs::canonicalize(output).is_ok_and(|path| path == source_path) {
        bail!(
            InvalidInput,
            "CPU output must not replace its PolyASM source"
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
                "CPU output must not replace its PolyASM source"
            )
        }
    }
    let image = compile(Compiling {
        source,
        target,
        entry,
    })?;
    std::fs::write(output, image)?;
    executable(output)?;
    #[cfg(feature = "tracing")]
    tracing::info!(machine = target.name(), output = %output.display(), "compiled standalone CPU executable");
    Ok(())
}
pub(super) fn execute(execution: Execution<'_>) -> Result<Vec<f64>> {
    let Execution {
        source,
        target,
        samples,
        entry,
        vm,
    } = execution;
    vm.validate_stdout(source)?;
    if source
        .extension()
        .is_some_and(|extension| extension == "poly")
    {
        vm.validate_linux_entry()?;
        let temporary = tempfile::tempdir()?;
        let output = temporary.path().join("guest.elf");
        build(Building {
            source,
            output: &output,
            target,
            entry,
        })?;
        vm.execute(vm::Execution {
            source: &output,
            target,
            samples,
        })
    } else {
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
#[cfg(unix)]
fn executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}
#[cfg(not(unix))]
fn executable(_path: &Path) -> Result<()> {
    Ok(())
}
