//! Verilog simulation, lint, synthesis, and explicit FPGA deployment.

use ::std::{
    ffi::OsString,
    path::{Path, PathBuf},
    string::String,
    vec::Vec,
};

use crate::{
    Artifact, BuildOutput, ExternalCommand, ProcessOutput,
    artifact::{destination, input},
    error::{Error, Result, Tool},
    target::{ExpectedExit, FpgaBoard, Identifier, VerilogStandard},
};

/// Marker for an Icarus Verilog simulation image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VerilogImage {}

/// Marker for a Yosys JSON netlist.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FpgaNetlist {}

/// Marker for a vendor-produced FPGA bitstream.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FpgaBitstream {}

/// Installed or explicitly located Verilog and synthesis tools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerilogTools {
    pub iverilog: PathBuf,
    pub verilator: PathBuf,
    pub vvp: PathBuf,
    pub yosys: PathBuf,
}

impl Default for VerilogTools {
    fn default() -> Self {
        Self {
            iverilog: PathBuf::from("iverilog"),
            verilator: PathBuf::from("verilator"),
            vvp: PathBuf::from("vvp"),
            yosys: PathBuf::from("yosys"),
        }
    }
}

/// One complete Icarus elaboration request.
pub struct IcarusBuild<'a> {
    pub sources: &'a [PathBuf],
    pub output: &'a Path,
    pub standard: VerilogStandard,
    pub top: Option<&'a Identifier>,
}

/// One VVP execution of an elaborated design.
pub struct VvpRun<'a> {
    pub image: &'a Artifact<VerilogImage>,
    pub arguments: &'a [OsString],
    pub expected: ExpectedExit,
}

/// One Verilator lint request with no code generation side effect.
pub struct VerilatorLint<'a> {
    pub sources: &'a [PathBuf],
    pub top: Option<&'a Identifier>,
}

/// One board-specific Yosys netlist request.
pub struct YosysSynthesis<'a> {
    pub sources: &'a [PathBuf],
    pub output: &'a Path,
    pub top: &'a Identifier,
    pub board: FpgaBoard,
}

/// A netlist whose board identity remains attached to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardNetlist {
    pub artifact: Artifact<FpgaNetlist>,
    pub board: FpgaBoard,
}

/// Yosys output and its board-typed artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesisOutput {
    pub netlist: BoardNetlist,
    pub process: ProcessOutput,
}

/// An explicit vendor compiler that converts one netlist to a bitstream.
///
/// The compiler command is a prefix already configured for `board`; this
/// runner appends the netlist path and output path as two distinct argv
/// entries.  No generic target is substituted when a board tool is absent.
pub struct BitstreamBuild<'a> {
    pub command: &'a ExternalCommand,
    pub netlist: &'a BoardNetlist,
    pub output: &'a Path,
}

/// A bitstream whose board identity cannot be discarded accidentally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardBitstream {
    pub artifact: Artifact<FpgaBitstream>,
    pub board: FpgaBoard,
}

/// Vendor compiler output and its board-typed bitstream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitstreamOutput {
    pub bitstream: BoardBitstream,
    pub process: ProcessOutput,
}

/// An explicit programmer command for one physical FPGA.
///
/// The bitstream path is appended as the final argv entry.  The command
/// prefix therefore owns cable, serial number, and board-specific options.
pub struct ProgramFpga<'a> {
    pub command: &'a ExternalCommand,
    pub bitstream: &'a BoardBitstream,
    pub expected: ExpectedExit,
}

impl VerilogTools {
    /// Elaborates Verilog into a runnable VVP artifact.
    pub fn build_icarus(
        &self,
        request: IcarusBuild<'_>,
    ) -> Result<BuildOutput<VerilogImage>> {
        sources(request.sources)?;
        destination(request.output)?;
        let mut arguments = Vec::with_capacity(request.sources.len() + 6);
        arguments.push(OsString::from(request.standard.icarus_argument()));
        arguments.push(OsString::from("-o"));
        arguments.push(request.output.as_os_str().into());
        if let Some(top) = request.top {
            arguments.push(OsString::from("-s"));
            arguments.push(OsString::from(top.as_str()));
        }
        arguments.extend(
            request
                .sources
                .iter()
                .map(|source| source.as_os_str().into()),
        );
        let process = ExternalCommand {
            executable: self.iverilog.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::IcarusVerilog, ExpectedExit::Success)?;
        Ok(BuildOutput {
            artifact: Artifact::existing(request.output)?,
            process,
        })
    }

    /// Runs an elaborated design and captures both simulator streams.
    pub fn run_vvp(&self, request: VvpRun<'_>) -> Result<ProcessOutput> {
        let mut arguments = Vec::with_capacity(request.arguments.len() + 1);
        arguments.push(request.image.path().as_os_str().into());
        arguments.extend_from_slice(request.arguments);
        ExternalCommand {
            executable: self.vvp.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Vvp, request.expected)
    }

    /// Asks Verilator to reject semantic and width mistakes without building.
    pub fn lint_verilator(
        &self,
        request: VerilatorLint<'_>,
    ) -> Result<ProcessOutput> {
        sources(request.sources)?;
        let mut arguments = Vec::with_capacity(request.sources.len() + 3);
        arguments.push(OsString::from("--lint-only"));
        if let Some(top) = request.top {
            arguments.push(OsString::from("--top-module"));
            arguments.push(OsString::from(top.as_str()));
        }
        arguments.extend(
            request
                .sources
                .iter()
                .map(|source| source.as_os_str().into()),
        );
        ExternalCommand {
            executable: self.verilator.clone(),
            arguments,
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Verilator, ExpectedExit::Success)
    }

    /// Produces an exact-family Yosys netlist, stopping at unsupported
    /// families.
    pub fn synthesize_yosys(
        &self,
        request: YosysSynthesis<'_>,
    ) -> Result<SynthesisOutput> {
        sources(request.sources)?;
        destination(request.output)?;
        let pass = request.board.yosys_pass().ok_or_else(|| {
            Error::UnsupportedTarget {
                target: String::from(request.board.target()),
                tool: Tool::Yosys,
            }
        })?;
        let mut script = String::new();
        for source in request.sources {
            script.push_str("read_verilog -sv -noautowire ");
            script.push_str(&yosys_path(source)?);
            script.push_str("; ");
        }
        script.push_str("hierarchy -check -top ");
        script.push_str(request.top.as_str());
        script.push_str("; ");
        script.push_str(pass);
        script.push_str(" -top ");
        script.push_str(request.top.as_str());
        script.push_str("; check");
        let process = ExternalCommand {
            executable: self.yosys.clone(),
            arguments: vec![
                OsString::from("-q"),
                OsString::from("-p"),
                OsString::from(script),
                OsString::from("-o"),
                request.output.as_os_str().into(),
            ],
            environment: Vec::new(),
            current_directory: None,
        }
        .run(Tool::Yosys, ExpectedExit::Success)?;
        Ok(SynthesisOutput {
            netlist: BoardNetlist {
                artifact: Artifact::existing(request.output)?,
                board: request.board,
            },
            process,
        })
    }
}

/// Runs the explicit vendor compiler and validates its claimed bitstream.
pub fn build_bitstream(request: BitstreamBuild<'_>) -> Result<BitstreamOutput> {
    destination(request.output)?;
    let mut command = request.command.clone();
    command
        .arguments
        .push(request.netlist.artifact.path().as_os_str().into());
    command.arguments.push(request.output.as_os_str().into());
    let process = command.run(Tool::FpgaCompiler, ExpectedExit::Success)?;
    Ok(BitstreamOutput {
        bitstream: BoardBitstream {
            artifact: Artifact::existing(request.output)?,
            board: request.netlist.board,
        },
        process,
    })
}

/// Programs the exact board named by the bitstream through an explicit tool.
pub fn program(request: ProgramFpga<'_>) -> Result<ProcessOutput> {
    let mut command = request.command.clone();
    command
        .arguments
        .push(request.bitstream.artifact.path().as_os_str().into());
    command.run(Tool::FpgaProgrammer, request.expected)
}

fn sources(paths: &[PathBuf]) -> Result<()> {
    if paths.is_empty() {
        return Err(Error::InvalidRequest {
            detail: "a Verilog invocation needs at least one source",
        });
    }
    for path in paths {
        input(path)?;
    }
    Ok(())
}

fn yosys_path(path: &Path) -> Result<String> {
    let text = path.to_str().ok_or(Error::InvalidRequest {
        detail: "Yosys script paths must be valid UTF-8",
    })?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidRequest {
            detail: "Yosys script paths cannot contain control characters",
        });
    }
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if matches!(character, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}
