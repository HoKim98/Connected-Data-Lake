//! A launched executable as the guest state a polytime walk enters.
//!
//! Emission stays with the machine that owns the instruction set, and the
//! process boundary is this crate's. [`Launched`] is that boundary under
//! [`Environment`]: entering the executable's entry record runs one request
//! through an [`Engine`] (QEMU user mode, a booted board, or any engine that
//! answers an [`Output`]), and the exit code lands in register zero. The
//! process owns its memory, so the linear memory this lends is the captured
//! standard output of the last run.

use ::alloc::{vec, vec::Vec};
use ::polytime_core::{
    capability::Capabilities,
    environment::{Calling, Environment},
};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{Architecture, Engine, Output, Status};

/// What one [`Launched`] opens over.
pub struct Launching<'a, E, R: ?Sized> {
    /// The engine every run goes through.
    pub engine: &'a E,
    /// The request every run hands the engine.
    pub request: &'a R,
    /// The instruction set the executable is written in.
    pub architecture: Architecture,
    /// The record the executable enters.
    pub entry: u32,
}

/// One executable entered through an engine, as a polytime environment.
pub struct Launched<'a, E, R: ?Sized> {
    /// The engine every run goes through.
    engine: &'a E,
    /// The request every run hands the engine.
    request: &'a R,
    /// The instruction set the executable is written in.
    architecture: Architecture,
    /// The record the executable enters.
    entry: u32,
    /// The standard output of the last run.
    linear: Vec<u8>,
    /// The exit code of the last run, in register zero.
    registers: Vec<u64>,
    /// Everything the last run answered.
    output: Option<Output>,
}

impl<'a, E, R: ?Sized> Launched<'a, E, R> {
    /// Opens the environment over one engine and one request.
    #[inline]
    pub fn open(launching: Launching<'a, E, R>) -> Self {
        let Launching {
            engine,
            request,
            architecture,
            entry,
        } = launching;
        Self {
            engine,
            request,
            architecture,
            entry,
            linear: Vec::new(),
            registers: vec![0],
            output: None,
        }
    }

    /// Answers everything the last run answered.
    #[inline]
    pub const fn output(&self) -> Option<&Output> {
        self.output.as_ref()
    }
}

impl<E, R> Environment for Launched<'_, E, R>
where
    E: Engine<R, Output = Output>,
    R: ?Sized,
{
    /// Answers a hosted 64-bit Linux process of the executable's
    /// instruction set.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.architecture.capabilities()
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Runs the executable once and answers status zero with its exit code
    /// in register zero; a signal, a deadline or an output limit stops the
    /// entry by name.
    fn enter(&mut self, record: u32) -> Result<u32> {
        if record != self.entry {
            bail!(
                Unsupported,
                "the executable enters record {}, and record {record} is asked",
                self.entry
            )
        }
        let output = self.engine.run(self.request)?;
        let code = match output.status {
            Status::Exited(code) => code,
            Status::Signaled(signal) => {
                bail!(Interrupted, "the executable stops at signal {signal}")
            }
            Status::TimedOut => {
                bail!(TimedOut, "the executable outlasts its deadline")
            }
            Status::OutputLimit => {
                bail!(OutOfMemory, "the executable outgrows its output limit")
            }
        };
        if let Some(answer) = self.registers.first_mut() {
            *answer = u64::from(code);
        }
        self.linear.clone_from(&output.stdout);
        self.output = Some(output);
        Ok(0)
    }

    /// Answers the process's ownership of every system call it makes.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "host call {} belongs to the launched process, which makes its \
             system calls itself",
            calling.ordinal
        )
    }
}
