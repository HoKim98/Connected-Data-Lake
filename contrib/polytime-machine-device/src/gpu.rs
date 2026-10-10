//! PTX assembly, CUDA capability discovery, and explicit kernel launch.

use ::std::{
    ffi::OsString,
    path::{Path, PathBuf},
    string::{String, ToString},
    vec::Vec,
};

use ::polytime_core::{capability::Capabilities, environment::Environment};

use crate::{
    Artifact, ExternalCommand, ProcessOutput,
    artifact::{destination, input},
    environment::{Launching, Runner},
    error::{Error, Result, Tool},
    target::{
        ComputeCapability, CudaDevice, ExpectedExit, Identifier,
        PtxOptimization,
    },
};

/// Answers one offer per CUDA device the driver lists: what the machine
/// that writes the kernel says of itself, launched through a [`Runner`]
/// onto that device and keyed by the device's ordinal.
///
/// A runner names the device-launched GPU machine among the machines a
/// deployment makes available, and a placement weighs these offers beside
/// every other one; a host whose driver lists no device answers the stop
/// the driver query raises.
pub fn launched(
    capabilities: Capabilities,
) -> Result<Vec<(u32, Capabilities)>> {
    let launch = ExternalCommand::default();
    Ok(CudaTools::default()
        .devices()?
        .into_iter()
        .map(|device| {
            let runner = Runner::open(Launching {
                command: &launch,
                tool: Tool::CudaLauncher,
                expected: ExpectedExit::Success,
                capabilities,
                entry: 0,
            });
            (device.ordinal(), runner.capabilities())
        })
        .collect())
}

/// Marker for a PTXAS-produced CUDA binary.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PtxBinary {}

/// A CUDA binary with the architecture PTXAS actually assembled for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaModule {
    pub artifact: Artifact<PtxBinary>,
    pub capability: ComputeCapability,
    pub relocatable: bool,
}

/// PTX assembler output and its typed CUDA binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtxBuildOutput {
    pub module: CudaModule,
    pub process: ProcessOutput,
}

/// Installed or explicitly located NVIDIA tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaTools {
    pub nvidia_smi: PathBuf,
    pub ptxas: PathBuf,
}

impl Default for CudaTools {
    fn default() -> Self {
        Self {
            nvidia_smi: PathBuf::from("nvidia-smi"),
            ptxas: PathBuf::from("ptxas"),
        }
    }
}

/// One complete PTX assembler request.
pub struct PtxAssemble<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub capability: ComputeCapability,
    pub optimization: PtxOptimization,
    pub relocatable: bool,
}

/// An explicit CUDA launcher invocation.
///
/// The launcher receives `--device N --module FILE --entry NAME --` followed
/// by `arguments`.  It owns CUDA Driver API setup and kernel parameter ABI;
/// this crate reports a CUDA launch from the CUDA device alone.
pub struct CudaRun<'a> {
    pub launcher: &'a ExternalCommand,
    pub module: &'a CudaModule,
    pub entry: &'a Identifier,
    pub device: &'a CudaDevice,
    pub arguments: &'a [OsString],
    pub expected: ExpectedExit,
}

/// One accepted CUDA launcher result, tied to its physical device ordinal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CudaRunOutput {
    pub device_ordinal: u32,
    pub process: ProcessOutput,
}

impl CudaTools {
    /// Assembles PTX for an exact compute capability.
    pub fn assemble(&self, request: PtxAssemble<'_>) -> Result<PtxBuildOutput> {
        input(request.source)?;
        destination(request.output)?;
        let mut arguments = vec![
            OsString::from(request.optimization.argument()),
            OsString::from(format!(
                "--gpu-name={}",
                request.capability.ptx_target()
            )),
        ];
        if request.relocatable {
            arguments.push(OsString::from("--compile-only"));
        }
        arguments.extend([
            request.source.as_os_str().into(),
            OsString::from("-o"),
            request.output.as_os_str().into(),
        ]);
        let process = ExternalCommand {
            executable: self.ptxas.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Ptxas, ExpectedExit::Success)?;
        Ok(PtxBuildOutput {
            module: CudaModule {
                artifact: Artifact::existing(request.output)?,
                capability: request.capability,
                relocatable: request.relocatable,
            },
            process,
        })
    }

    /// Queries real CUDA devices; missing drivers and malformed rows
    /// stop with an error.
    pub fn devices(&self) -> Result<Vec<CudaDevice>> {
        let output = ExternalCommand {
            executable: self.nvidia_smi.clone(),
            arguments: vec![
                OsString::from(
                    "--query-gpu=index,name,compute_cap,memory.total",
                ),
                OsString::from("--format=csv,noheader,nounits"),
            ],
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::NvidiaSmi, ExpectedExit::Success)?;
        parse_devices(&output.stdout)
    }
}

/// Enters an explicit CUDA launcher after checking its device capability.
pub fn run_cuda(request: CudaRun<'_>) -> Result<CudaRunOutput> {
    if request.module.relocatable {
        return Err(Error::InvalidRequest {
            detail: "a launch takes a linked PTX module; a relocatable object stays unlaunched",
        });
    }
    if request.device.capability < request.module.capability {
        return Err(Error::UnsupportedTarget {
            target: request.module.capability.ptx_target(),
            tool: Tool::CudaLauncher,
        });
    }
    let mut command = request.launcher.clone();
    command.arguments.extend([
        OsString::from("--device"),
        OsString::from(request.device.ordinal.to_string()),
        OsString::from("--module"),
        request.module.artifact.path().as_os_str().into(),
        OsString::from("--entry"),
        OsString::from(request.entry.as_str()),
        OsString::from("--"),
    ]);
    command.arguments.extend_from_slice(request.arguments);
    let process = command.run(Tool::CudaLauncher, request.expected)?;
    Ok(CudaRunOutput {
        device_ordinal: request.device.ordinal,
        process,
    })
}

fn parse_devices(bytes: &[u8]) -> Result<Vec<CudaDevice>> {
    let text = ::std::str::from_utf8(bytes).map_err(|_| {
        Error::MalformedCapability {
            line: String::from("non-UTF-8 nvidia-smi output"),
        }
    })?;
    let mut devices = Vec::new();
    for row in text.lines().filter(|line| !line.trim().is_empty()) {
        let columns: Vec<&str> = row.split(',').map(str::trim).collect();
        let [ordinal, name, capability, memory] = columns.as_slice() else {
            return Err(Error::MalformedCapability {
                line: String::from(row),
            });
        };
        let ordinal =
            ordinal.parse().map_err(|_| Error::MalformedCapability {
                line: String::from(row),
            })?;
        let memory_mib =
            memory.parse().map_err(|_| Error::MalformedCapability {
                line: String::from(row),
            })?;
        let mut numbers = capability.split('.');
        let major = numbers.next().and_then(|number| number.parse().ok());
        let minor = numbers.next().and_then(|number| number.parse().ok());
        if numbers.next().is_some() {
            return Err(Error::MalformedCapability {
                line: String::from(row),
            });
        }
        let capability = major
            .zip(minor)
            .and_then(|(major, minor)| ComputeCapability::checked(major, minor))
            .ok_or_else(|| Error::MalformedCapability {
                line: String::from(row),
            })?;
        devices.push(CudaDevice {
            ordinal,
            name: String::from(*name),
            capability,
            memory_mib,
        });
    }
    if devices.is_empty() {
        return Err(Error::MalformedCapability {
            line: String::from("nvidia-smi returned no CUDA devices"),
        });
    }
    Ok(devices)
}
