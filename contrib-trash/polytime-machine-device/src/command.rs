//! Shell-free process execution shared by device toolchains.

use ::std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::{Command, Output},
    vec::Vec,
};

use crate::{
    error::{Error, Result, Tool},
    target::ExpectedExit,
};

/// One environment entry, kept as two arguments rather than shell text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentVariable {
    pub name: OsString,
    pub value: OsString,
}

/// A process invocation whose argument boundaries stay fixed, with zero shell
/// parsing between them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalCommand {
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: Vec<EnvironmentVariable>,
    pub current_directory: Option<PathBuf>,
}

/// The portable portion of an observed child status.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProcessStatus {
    pub code: Option<i32>,
    pub success: bool,
}

/// Captured output from one accepted child execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOutput {
    pub status: ProcessStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl From<Output> for ProcessOutput {
    #[inline]
    fn from(output: Output) -> Self {
        Self {
            status: ProcessStatus {
                code: output.status.code(),
                success: output.status.success(),
            },
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }
}

impl ExternalCommand {
    /// Executes this exact argv and answers every unexpected child status
    /// with [`Error::ChildFailed`].
    #[::wasm_direct_core::tracing::instrument(
        name = "device_command_run",
        level = Level::INFO,
        fields(
            executable = ?self.executable,
            expected = ?expected,
            tool = ?tool,
        ),
        err(Debug),
    )]
    pub fn run(
        &self,
        tool: Tool,
        expected: ExpectedExit,
    ) -> Result<ProcessOutput> {
        if self.executable.as_os_str().is_empty() {
            return Err(Error::InvalidRequest {
                detail: "an external executable needs a nonempty path",
            });
        }
        for variable in &self.environment {
            if variable.name.is_empty()
                || variable.name.as_encoded_bytes().contains(&b'=')
                || variable.name.as_encoded_bytes().contains(&0)
                || variable.value.as_encoded_bytes().contains(&0)
            {
                return Err(Error::InvalidRequest {
                    detail: "an environment entry contains an invalid name or NUL",
                });
            }
        }
        let mut command = Command::new(&self.executable);
        command.args(&self.arguments);
        for variable in &self.environment {
            command.env(&variable.name, &variable.value);
        }
        if let Some(directory) = &self.current_directory {
            command.current_dir(directory);
        }
        let output = command.output().map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::ToolUnavailable {
                    tool,
                    executable: self.executable.clone(),
                }
            } else {
                Error::SpawnFailed {
                    tool,
                    executable: self.executable.clone(),
                    kind: error.kind(),
                }
            }
        })?;
        let output = ProcessOutput::from(output);
        if !expected.accepts(output.status.code) {
            return Err(Error::ChildFailed {
                tool,
                status: output.status,
                stderr: output.stderr,
            });
        }
        Ok(output)
    }
}
