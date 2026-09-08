//! DPA/DPU AArch64 assembly, static linking, and explicit target execution.

use ::std::{
    ffi::OsString,
    path::{Path, PathBuf},
    vec::Vec,
};

use crate::{
    Artifact, BuildOutput, ExternalCommand, ProcessOutput,
    artifact::{destination, input},
    error::{Error, Result, Tool},
    target::{DpuArchitecture, ExecutionPlace, ExpectedExit, Identifier},
};

/// Marker for an AArch64 relocatable object emitted for a DPA/DPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DpuObject {}

/// Marker for a statically linked AArch64 DPA/DPU image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DpuExecutable {}

/// Installed or explicitly located cross-binutils.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpuTools {
    pub assembler: PathBuf,
    pub linker: PathBuf,
}

impl Default for DpuTools {
    fn default() -> Self {
        Self {
            assembler: PathBuf::from("aarch64-linux-gnu-as"),
            linker: PathBuf::from("aarch64-linux-gnu-ld"),
        }
    }
}

/// One DPA/DPU assembly request.
pub struct AssembleDpu<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub architecture: DpuArchitecture,
}

/// One static DPA/DPU link request.
pub struct LinkDpu<'a> {
    pub objects: &'a [Artifact<DpuObject>],
    pub output: &'a Path,
    pub entry: &'a Identifier,
}

/// One explicit VM or bare-metal runner request.
///
/// `runner` is a command prefix.  The executable and `arguments` are appended
/// as separate argv entries.  A QEMU path therefore comes from
/// `polytime-machine-qemu` or caller configuration rather than this crate.
pub struct RunDpu<'a> {
    pub runner: &'a ExternalCommand,
    pub executable: &'a Artifact<DpuExecutable>,
    pub arguments: &'a [OsString],
    pub place: ExecutionPlace,
    pub expected: ExpectedExit,
}

/// An accepted DPA/DPU execution tied to its declared placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpuRunOutput {
    pub place: ExecutionPlace,
    pub process: ProcessOutput,
}

impl DpuTools {
    /// Converts the AArch64 text emitted by `polytime-machine-dpu` to ELF.
    pub fn assemble(
        &self,
        request: AssembleDpu<'_>,
    ) -> Result<BuildOutput<DpuObject>> {
        input(request.source)?;
        destination(request.output)?;
        let process = ExternalCommand {
            executable: self.assembler.clone(),
            arguments: vec![
                OsString::from(request.architecture.assembler_argument()),
                request.source.as_os_str().into(),
                OsString::from("-o"),
                request.output.as_os_str().into(),
            ],
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Aarch64Assembler, ExpectedExit::Success)?;
        Ok(BuildOutput {
            artifact: Artifact::existing(request.output)?,
            process,
        })
    }

    /// Statically links one or more DPA/DPU objects around an explicit entry.
    pub fn link(
        &self,
        request: LinkDpu<'_>,
    ) -> Result<BuildOutput<DpuExecutable>> {
        if request.objects.is_empty() {
            return Err(Error::InvalidRequest {
                detail: "a DPU link needs at least one object",
            });
        }
        destination(request.output)?;
        let mut arguments = Vec::with_capacity(request.objects.len() + 5);
        arguments.push(OsString::from("-e"));
        arguments.push(OsString::from(request.entry.as_str()));
        arguments.extend(
            request
                .objects
                .iter()
                .map(|object| object.path().as_os_str().into()),
        );
        arguments.push(OsString::from("-o"));
        arguments.push(request.output.as_os_str().into());
        let process = ExternalCommand {
            executable: self.linker.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Aarch64Linker, ExpectedExit::Success)?;
        Ok(BuildOutput {
            artifact: Artifact::existing(request.output)?,
            process,
        })
    }
}

/// Runs a linked DPA/DPU image through the exact command supplied by caller.
pub fn run(request: RunDpu<'_>) -> Result<DpuRunOutput> {
    let mut command = request.runner.clone();
    command
        .arguments
        .push(request.executable.path().as_os_str().into());
    command.arguments.extend_from_slice(request.arguments);
    let process = command.run(Tool::DpuRunner, request.expected)?;
    Ok(DpuRunOutput {
        place: request.place,
        process,
    })
}
