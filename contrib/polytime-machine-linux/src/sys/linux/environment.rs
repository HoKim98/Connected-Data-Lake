//! One loaded program as the guest state a polytime walk enters.
//!
//! `polytime-machine-ebpf` writes the instruction words and stops there; the
//! loading half of the eBPF machine is this crate's. [`LinuxEnvironment`] is
//! that half under [`Environment`]: the kernel steps the program, so entering
//! its linked entry is one `BPF_PROG_TEST_RUN` over the context bytes the
//! environment holds. The linked data allocation is the guest's linear
//! memory, written to the program's map before each run and read back after
//! it, and the kernel's `r0` lands in register zero. Kernel helpers resolve
//! inside the kernel, so every host call the program makes stays there.

use ::alloc::{vec, vec::Vec};
use ::polytime_core::{
    capability::Capabilities,
    environment::{Calling, Environment},
};
use ::polytime_machine_ebpf::consts::REGISTERS;
use ::wasm_direct_core::{error::bail, result::Result};

use super::{DataUpdate, LinuxProgram, ProgramRun};

/// What one [`LinuxEnvironment`] opens over.
pub struct Opening<'a> {
    /// The loaded program the kernel steps.
    pub program: &'a mut LinuxProgram,
    /// The record the program was linked to enter.
    pub entry: u32,
    /// The packet or context bytes every run is handed.
    pub context: &'a [u8],
}

/// One loaded kernel program as the state a polytime walk enters.
pub struct LinuxEnvironment<'a> {
    /// The loaded program the kernel steps.
    program: &'a mut LinuxProgram,
    /// The record the program was linked to enter.
    entry: u32,
    /// The context bytes the next run is handed, and the bytes the last run
    /// left once one ran.
    context: Vec<u8>,
    /// The linked data allocation, the guest's linear memory.
    linear: Vec<u8>,
    /// The register file: `r0` after a run, the rest as the caller set them.
    registers: Vec<u64>,
}

impl<'a> LinuxEnvironment<'a> {
    /// Opens the environment over one loaded program, its linked entry and
    /// the context bytes every run is handed.
    pub fn open(opening: Opening<'a>) -> Result<Self> {
        let Opening {
            program,
            entry,
            context,
        } = opening;
        let linear = if program.carries_data() {
            program.read_data()?
        } else {
            Vec::new()
        };
        Ok(Self {
            program,
            entry,
            context: context.to_vec(),
            linear,
            registers: vec![0; usize::from(REGISTERS)],
        })
    }

    /// Answers the context bytes the last run left.
    #[inline]
    pub fn context(&self) -> &[u8] {
        &self.context
    }
}

impl Environment for LinuxEnvironment<'_> {
    /// Answers the eBPF preset with the plugins the eBPF machine stands on,
    /// the profile the program was emitted for.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        crate::consts::CAPABILITIES
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Runs the program once in the kernel and answers status zero, with
    /// `r0` in register zero and the linked data read back.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if record != self.entry {
            bail!(
                Unsupported,
                "the loaded program enters record {}, and record {record} is \
                 asked",
                self.entry
            )
        }
        if self.program.carries_data() {
            self.program.update_data(DataUpdate {
                bytes: &self.linear,
            })?;
        }
        let output = self.program.run(ProgramRun {
            input: &self.context,
            repeat: 1,
        })?;
        if self.program.carries_data() {
            self.linear = self.program.read_data()?;
        }
        if let Some(answer) = self.registers.first_mut() {
            *answer = u64::from(output.return_value);
        }
        self.context = output.bytes;
        Ok(0)
    }

    /// Answers the kernel's ownership of every helper the program calls.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "helper {} resolves inside the kernel, which steps the loaded \
             program",
            calling.ordinal
        )
    }
}
