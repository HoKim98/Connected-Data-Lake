//! Immutable interpreter instructions reusable across record invocations.

use polyasm_format::ir::Program;
use polytime_backend_jit::analysis::{Bodies, Metrics, shape_ir};
use wasm_direct_core::error::bail;

use crate::{Environment, Guard, InterpretOptions, Ran, Reach, Result, run};

/// A program shaped under one fixed policy. Registers, memory, call frames
/// and packet proofs belong to each invocation and are never cached here.
pub struct Prepared {
    bodies: Bodies,
    options: InterpretOptions,
}

impl Prepared {
    pub(crate) fn new(
        program: &(impl Program + ?Sized),
        options: InterpretOptions,
    ) -> Result<Self> {
        let bodies =
            shape_ir(program, &options.shape, &mut Metrics::default())?;
        Ok(Self { bodies, options })
    }

    /// Enters a record with fresh invocation state over the supplied memory.
    pub fn perform<E: Environment + ?Sized>(
        &self,
        reach: Reach,
        environment: &mut E,
    ) -> Result<Ran> {
        self.perform_under(reach, environment, &())
    }

    /// Applies the caller's execution limits independently on every entry.
    pub fn perform_under<E, G>(
        &self,
        reach: Reach,
        environment: &mut E,
        plugin: &G,
    ) -> Result<Ran>
    where
        E: Environment + ?Sized,
        G: Guard + ?Sized,
    {
        let record = match reach {
            Reach::Loaded => match self.bodies.entry() {
                Some(entry) => entry,
                None => {
                    bail!(InvalidData, "the program declares no entry record")
                }
            },
            Reach::Entered(record) => record,
        };
        run(&self.bodies, record, environment, &self.options, plugin)
    }
}
