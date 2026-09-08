//! Typed refusal at an external device boundary.

use ::std::{fmt, io, path::PathBuf, string::String, vec::Vec};

use crate::command::ProcessStatus;

/// The external component responsible for one process invocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    IcarusVerilog,
    Vvp,
    Verilator,
    Yosys,
    FpgaCompiler,
    FpgaProgrammer,
    Ptxas,
    NvidiaSmi,
    CudaLauncher,
    Aarch64Assembler,
    Aarch64Linker,
    DpuRunner,
    P4Compiler,
    P4Simulator,
}

/// Every way a device runner can refuse without reporting a false success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRequest {
        detail: &'static str,
    },
    InputUnavailable {
        path: PathBuf,
        kind: io::ErrorKind,
    },
    OutputAlreadyExists {
        path: PathBuf,
    },
    OutputUnavailable {
        path: PathBuf,
        kind: io::ErrorKind,
    },
    EmptyOutput {
        path: PathBuf,
    },
    ToolUnavailable {
        tool: Tool,
        executable: PathBuf,
    },
    SpawnFailed {
        tool: Tool,
        executable: PathBuf,
        kind: io::ErrorKind,
    },
    ChildFailed {
        tool: Tool,
        status: ProcessStatus,
        stderr: Vec<u8>,
    },
    UnsupportedTarget {
        target: String,
        tool: Tool,
    },
    MalformedCapability {
        line: String,
    },
}

/// Device runner result.
pub type Result<T> = ::core::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { detail } => formatter.write_str(detail),
            Self::InputUnavailable { path, kind } => {
                write!(
                    formatter,
                    "input {} is unavailable: {kind:?}",
                    path.display()
                )
            }
            Self::OutputAlreadyExists { path } => {
                write!(formatter, "output {} already exists", path.display())
            }
            Self::OutputUnavailable { path, kind } => {
                write!(
                    formatter,
                    "output {} is unavailable: {kind:?}",
                    path.display()
                )
            }
            Self::EmptyOutput { path } => {
                write!(
                    formatter,
                    "tool produced an empty output at {}",
                    path.display()
                )
            }
            Self::ToolUnavailable { tool, executable } => {
                write!(
                    formatter,
                    "{tool:?} executable {} was not found",
                    executable.display()
                )
            }
            Self::SpawnFailed {
                tool,
                executable,
                kind,
            } => {
                write!(
                    formatter,
                    "{tool:?} executable {} did not start: {kind:?}",
                    executable.display()
                )
            }
            Self::ChildFailed { tool, status, .. } => {
                write!(formatter, "{tool:?} ended with {status:?}")
            }
            Self::UnsupportedTarget { target, tool } => {
                write!(
                    formatter,
                    "{tool:?} has no exact implementation for {target}"
                )
            }
            Self::MalformedCapability { line } => {
                write!(formatter, "CUDA capability row is malformed: {line}")
            }
        }
    }
}

impl ::std::error::Error for Error {}
