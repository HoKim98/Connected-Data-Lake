//! P4 compilation and explicit switch/smart-NIC execution boundaries.

use ::std::{
    ffi::OsString,
    path::{Path, PathBuf},
    string::ToString,
    vec::Vec,
};

use crate::{
    Artifact, ExternalCommand, ProcessOutput,
    artifact::{destination, input},
    error::{Error, Result, Tool},
    target::{ExecutionPlace, ExpectedExit, P4Architecture, P4Interface},
};

/// Marker for a compiler-produced P4 pipeline artifact.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum P4Program {}

/// A P4 pipeline whose architecture remains explicit at execution time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4Pipeline {
    pub artifact: Artifact<P4Program>,
    pub architecture: P4Architecture,
}

/// P4 compiler output and the exact child that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4BuildOutput {
    pub pipeline: P4Pipeline,
    pub process: ProcessOutput,
}

/// Installed or explicitly located P4 tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4Tools {
    pub compiler: PathBuf,
    pub bmv2: PathBuf,
}

impl Default for P4Tools {
    fn default() -> Self {
        Self {
            compiler: PathBuf::from("p4c"),
            bmv2: PathBuf::from("simple_switch"),
        }
    }
}

/// One portable `p4c` compilation request.
pub struct CompileP4<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub architecture: P4Architecture,
}

/// One custom compiler request for a vendor P4/DPA target.
///
/// `source` and `output` are appended to the configured argv prefix.  The
/// caller's prefix therefore owns vendor target, board, and optimization
/// switches while this runner validates both filesystem boundaries.
pub struct CompileP4Custom<'a> {
    pub command: &'a ExternalCommand,
    pub source: &'a Path,
    pub output: &'a Path,
    pub architecture: P4Architecture,
}

/// One BMv2 `simple_switch` process.
pub struct RunBmv2<'a> {
    pub pipeline: &'a P4Pipeline,
    pub interfaces: &'a [P4Interface],
    pub device_id: u32,
    pub thrift_port: u16,
    pub arguments: &'a [OsString],
    pub expected: ExpectedExit,
}

/// One custom software switch, DPA runtime, or physical smart-NIC runner.
pub struct RunP4Custom<'a> {
    pub runner: &'a ExternalCommand,
    pub pipeline: &'a P4Pipeline,
    pub arguments: &'a [OsString],
    pub place: ExecutionPlace,
    pub expected: ExpectedExit,
}

/// An accepted P4 execution tied to its declared placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4RunOutput {
    pub place: ExecutionPlace,
    pub process: ProcessOutput,
}

impl P4Tools {
    /// Compiles P4 through the installed target-selecting `p4c` driver.
    pub fn compile(&self, request: CompileP4<'_>) -> Result<P4BuildOutput> {
        input(request.source)?;
        destination(request.output)?;
        let target = request.architecture.compiler_arguments();
        let process = ExternalCommand {
            executable: self.compiler.clone(),
            arguments: vec![
                OsString::from(target[0]),
                OsString::from(target[1]),
                OsString::from(target[2]),
                OsString::from(target[3]),
                OsString::from("--p4v"),
                OsString::from("16"),
                OsString::from("-o"),
                request.output.as_os_str().into(),
                request.source.as_os_str().into(),
            ],
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::P4Compiler, ExpectedExit::Success)?;
        Ok(P4BuildOutput {
            pipeline: P4Pipeline {
                artifact: Artifact::existing(request.output)?,
                architecture: request.architecture,
            },
            process,
        })
    }

    /// Runs a BMv2 switch, stopping at a pipeline for a different
    /// architecture.
    pub fn run_bmv2(&self, request: RunBmv2<'_>) -> Result<P4RunOutput> {
        if !matches!(
            request.pipeline.architecture,
            P4Architecture::Bmv2V1Model | P4Architecture::Bmv2Psa
        ) {
            return Err(Error::UnsupportedTarget {
                target: request.pipeline.architecture.compiler_arguments()[1]
                    .into(),
                tool: Tool::P4Simulator,
            });
        }
        let mut arguments = vec![
            OsString::from("--device-id"),
            OsString::from(request.device_id.to_string()),
            OsString::from("--thrift-port"),
            OsString::from(request.thrift_port.to_string()),
        ];
        for interface in request.interfaces {
            let argument = interface.argument().ok_or(Error::InvalidRequest {
                detail: "a P4 interface name is empty or contains a delimiter",
            })?;
            arguments.push(OsString::from("-i"));
            arguments.push(OsString::from(argument));
        }
        arguments.extend_from_slice(request.arguments);
        arguments.push(request.pipeline.artifact.path().as_os_str().into());
        let process = ExternalCommand {
            executable: self.bmv2.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::P4Simulator, request.expected)?;
        Ok(P4RunOutput {
            place: ExecutionPlace::VirtualMachine,
            process,
        })
    }
}

/// Runs an explicitly configured vendor compiler and validates its output.
pub fn compile_custom(request: CompileP4Custom<'_>) -> Result<P4BuildOutput> {
    input(request.source)?;
    destination(request.output)?;
    let mut command = request.command.clone();
    command.arguments.extend([
        request.source.as_os_str().into(),
        request.output.as_os_str().into(),
    ]);
    let process = command.run(Tool::P4Compiler, ExpectedExit::Success)?;
    Ok(P4BuildOutput {
        pipeline: P4Pipeline {
            artifact: Artifact::existing(request.output)?,
            architecture: request.architecture,
        },
        process,
    })
}

/// Runs a pipeline through one explicit software or hardware implementation.
pub fn run_custom(request: RunP4Custom<'_>) -> Result<P4RunOutput> {
    let mut command = request.runner.clone();
    command
        .arguments
        .push(request.pipeline.artifact.path().as_os_str().into());
    command.arguments.extend_from_slice(request.arguments);
    let process = command.run(Tool::P4Simulator, request.expected)?;
    Ok(P4RunOutput {
        place: request.place,
        process,
    })
}
