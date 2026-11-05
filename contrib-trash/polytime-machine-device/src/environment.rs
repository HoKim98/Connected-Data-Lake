//! A device runner as the guest state a polytime walk enters.
//!
//! The machine that owns the instruction set emits the artifact, and this
//! crate owns the next boundary: the named tool that loads it onto the
//! device and launches it. [`Runner`] is that boundary under
//! [`Environment`]: entering the artifact's entry record runs the runner's
//! command once, its exit code lands in register zero and its standard
//! output is the linear memory this lends.

use ::std::vec::Vec;

use ::polytime_core::{
    capability::Capabilities,
    environment::{Calling, Environment},
};
use ::wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use crate::{ExternalCommand, ProcessOutput, Tool, target::ExpectedExit};

/// What one [`Runner`] opens over.
pub struct Launching<'a> {
    /// The command that loads the artifact and launches it.
    pub command: &'a ExternalCommand,
    /// The tool the command is.
    pub tool: Tool,
    /// The exit the command answers on a success.
    pub expected: ExpectedExit,
    /// What the machine that emitted the artifact states of itself.
    pub capabilities: Capabilities,
    /// The record the artifact enters.
    pub entry: u32,
}

/// One device runner, as a polytime environment.
pub struct Runner<'a> {
    /// The command that loads the artifact and launches it.
    command: &'a ExternalCommand,
    /// The tool the command is.
    tool: Tool,
    /// The exit the command answers on a success.
    expected: ExpectedExit,
    /// What the machine that emitted the artifact states of itself.
    capabilities: Capabilities,
    /// The record the artifact enters.
    entry: u32,
    /// The standard output of the last run.
    linear: Vec<u8>,
    /// The exit code of the last run, in register zero.
    registers: [u64; 1],
    /// Everything the last run answered.
    output: Option<ProcessOutput>,
}

impl<'a> Runner<'a> {
    /// Opens the environment over one runner command.
    #[inline]
    pub fn open(launching: Launching<'a>) -> Self {
        let Launching {
            command,
            tool,
            expected,
            capabilities,
            entry,
        } = launching;
        Self {
            command,
            tool,
            expected,
            capabilities,
            entry,
            linear: Vec::new(),
            registers: [0],
            output: None,
        }
    }

    /// Answers everything the last run answered.
    #[inline]
    pub const fn output(&self) -> Option<&ProcessOutput> {
        self.output.as_ref()
    }
}

impl Environment for Runner<'_> {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Runs the command once and answers status zero with its exit code in
    /// register zero; an exit outside the expected one stops the entry with
    /// the tool's own report.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if record != self.entry {
            bail!(
                Unsupported,
                "the artifact enters record {}, and record {record} is asked",
                self.entry
            )
        }
        let output = self
            .command
            .run(self.tool, self.expected)
            .map_err(|stop| error!(Other, "{stop}"))?;
        let Some(code) = output.status.code else {
            bail!(Interrupted, "the {:?} runner stops at a signal", self.tool)
        };
        let [answer] = &mut self.registers;
        *answer = u64::from(code.cast_unsigned());
        self.linear.clone_from(&output.stdout);
        self.output = Some(output);
        Ok(0)
    }

    /// Answers the device's ownership of every call the artifact makes.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "host call {} belongs to the device the {:?} runner launches",
            calling.ordinal,
            self.tool
        )
    }
}
