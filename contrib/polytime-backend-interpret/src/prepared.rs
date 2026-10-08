//! Immutable interpreter instructions reusable across record invocations.

use ::alloc::vec::Vec;

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::analysis::{Bodies, Metrics, shape, shape_ir};
use ::polytime_core::placement::Placed;
use ::wasm_direct_core::error::bail;

use crate::{
    Environment, Guard, InterpretOptions, Ran, Reach, Result,
    step::{Index, Running, run},
};

/// A program shaped under one fixed policy, with where each record stands.
///
/// Registers, memory, call frames and packet provenance belong to each
/// invocation and stay with it. What is cached is everything a run reads and
/// leaves unwritten: the shape, the record and counter maps every call
/// consults, and the placement a compilation settled.
#[derive(Clone, Debug)]
pub struct Prepared {
    bodies: Bodies,
    index: Index,
    options: InterpretOptions,
    placed: Vec<Placed>,
}

impl Prepared {
    /// Shapes one decoded program.
    pub(crate) fn new(
        program: &(impl Program + ?Sized),
        options: InterpretOptions,
    ) -> Result<Self> {
        let bodies =
            shape_ir(program, &options.shape, &mut Metrics::default())?;
        Ok(Self::shaped(bodies, options))
    }

    /// Shapes one container's bytes.
    pub(crate) fn encoded(
        program: &[u8],
        options: InterpretOptions,
    ) -> Result<Self> {
        let bodies = shape(program, &options.shape, &mut Metrics::default())?;
        Ok(Self::shaped(bodies, options))
    }

    /// Holds a program that is shaped already, and reads its maps once.
    pub fn shaped(bodies: Bodies, options: InterpretOptions) -> Self {
        let index = Index::new(&bodies);
        Self {
            bodies,
            index,
            options,
            placed: Vec::new(),
        }
    }

    /// Answers the shape every run steps.
    #[inline]
    pub const fn bodies(&self) -> &Bodies {
        &self.bodies
    }

    /// Keeps where every record of the program goes.
    #[inline]
    pub(crate) fn place(&mut self, placed: Vec<Placed>) {
        self.placed = placed;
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
        run(Running {
            bodies: &self.bodies,
            index: &self.index,
            placed: &self.placed,
            record,
            environment,
            options: &self.options,
            plugin,
        })
    }
}
