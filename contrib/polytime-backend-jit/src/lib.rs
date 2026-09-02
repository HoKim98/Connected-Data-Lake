//! The backend that reaches a body when something first enters it.
//!
//! Reached through [`::polytime_core::backend::Backend`] and never by name.
//!
//! A backend abstracts *how* a body is reached; this one reaches it late. At
//! load it opens nothing, and when a record is entered that no machine has a
//! body for, it opens that one and no other. That is the whole of what makes
//! this backend the one it is: everything else -- what the passes decided,
//! and what each surviving step is directed as -- it shares with every other
//! compiling backend.
//!
//! It is **hardware-neutral**. What a directive becomes is the machine's, and
//! nothing here spells an instruction or sees one. The x86-64 encoder, the
//! register cache and the entry contract that used to live in this crate are
//! `contrib/polytime-machine-host`'s now.
//!
//! What a pass decides is [`::polytime_analysis`]'s, so the frame elision,
//! the jump threading, the loop rotation and the store-to-load forwarding
//! this backend relies on are the same decisions every other backend gets.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

extern crate alloc;

mod consts;
mod global;
pub mod options;
pub mod walk;

use alloc::vec::Vec;

use ::polyasm_format::ir::Program;
pub use ::polytime_analysis::Metrics;
use ::polytime_analysis::{Bodies, shape, shape_ir};
pub use ::polytime_core::{
    Result,
    backend::{Backend, Extent, Reach},
    capability::Capabilities,
    machine::Machine,
    placement::{Placed, Placement},
    plugin::{Guard, Plugin, Refusal},
};
use ::wasm_direct_core::error::bail;

pub use self::{options::JitOptions, walk::Counting};

/// The backend that opens a record when something first enters it.
#[derive(Clone, Debug, Default)]
pub struct JitBackend {
    options: JitOptions,
}

impl JitBackend {
    /// Reads a backend that reaches the way `options` asks.
    #[inline]
    pub const fn new(options: JitOptions) -> Self {
        Self { options }
    }

    /// Answers the policy this backend reaches with.
    #[inline]
    pub const fn options(&self) -> &JitOptions {
        &self.options
    }

    /// Answers whether one record is opened at `reach`.
    #[inline]
    fn wants(&self, reach: Reach, record: u32, entry: Option<u32>) -> bool {
        match reach {
            Reach::Loaded => {
                self.options.open_entry_at_load && entry == Some(record)
            }
            Reach::Entered(wanted) => wanted == record,
        }
    }

    /// Opens every record `reach` names, and answers how many that was.
    fn walk<const REGISTERS: usize, M, P, G>(
        &self,
        bodies: &Bodies,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        M: Machine<REGISTERS> + ?Sized,
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        let mut opened = 0;
        for body in bodies.bodies() {
            if !self.wants(reach, body.record, entry) {
                continue;
            }
            if !plugin.admits_record(body.record) {
                plugin.refuse(body.record, 0, Refusal::Record)?;
                continue;
            }
            walk::direct(
                bodies,
                body,
                &self.options,
                plugin,
                machine,
                &mut scratch,
                &[],
                ::polytime_core::consts::DEFAULT_MACHINE as usize,
            )?;
            plugin.settled(body.record)?;
            opened += 1;
        }
        Ok(opened)
    }

    /// Spreads one program's records over the machines that are present.
    ///
    /// Two passes and they cannot be one. Where a record goes has to be
    /// settled for *every* record before any is directed, because a call
    /// becomes one thing where the callee is on this machine and another
    /// where it is not, and the first record directed may call the last.
    ///
    /// The program is read here for one thing the shaped bodies do not carry:
    /// what each record *claimed* about itself. That claim is a request and
    /// not evidence -- an image is bytes, and whoever holds the file wrote
    /// them -- so it travels beside the plugin's own verdict rather than in
    /// place of it, and a policy that cannot tell them apart cannot be
    /// written.
    fn spread<const REGISTERS: usize, P, G, L, M>(
        &self,
        program: &P,
        bodies: &Bodies,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [Placed],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        L: Placement + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let offers: Vec<Capabilities> = machines
            .iter()
            .map(|machine| machine.capabilities())
            .collect();
        for body in bodies.bodies() {
            let Some(cell) = placed.get_mut(body.record as usize) else {
                bail!(
                    InvalidInput,
                    "a placement was given room for fewer records than this                      program carries"
                )
            };
            *cell = placement.machine_for(
                &walk::demands(
                    bodies,
                    body,
                    plugin,
                    program.attributes(body.record),
                ),
                &offers,
            );
        }
        let entry = bodies.entry();
        let mut scratch = Vec::new();
        let mut opened = 0;
        for body in bodies.bodies() {
            if !self.wants(reach, body.record, entry) {
                continue;
            }
            if !plugin.admits_record(body.record) {
                plugin.refuse(body.record, 0, Refusal::Record)?;
                continue;
            }
            let Some(here) = placed[body.record as usize].machine() else {
                continue;
            };
            let Some(machine) = machines.get_mut(here) else {
                bail!(
                    InvalidData,
                    "a placement named machine {here}, which was not offered"
                )
            };
            walk::direct(
                bodies,
                body,
                &self.options,
                plugin,
                *machine,
                &mut scratch,
                placed,
                here,
            )?;
            plugin.settled(body.record)?;
            opened += 1;
        }
        Ok(opened)
    }
}

impl<const REGISTERS: usize> Backend<REGISTERS> for JitBackend {
    /// Names how this backend reaches a body, not what it reaches it on.
    #[inline]
    fn name(&self) -> &str {
        &self.options.name
    }

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// The count is what the walk does, not a description of it: this runs
    /// the same walk against [`Counting`], which writes nothing down and adds
    /// one. A caller sizing a machine that has no heap may assert on it.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_extent",
        level = tracing::Level::INFO,
        skip(self, program, plugin, capabilities),
        err(Display),
    ))]
    fn extent<P, G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting::<REGISTERS>::new(*capabilities);
        self.walk(&bodies, reach, plugin, &mut counting)?;
        Ok(Extent {
            records: counting.records(),
            directives: counting.directives(),
            widest: counting.widest(),
        })
    }

    /// Makes whatever `reach` names runnable, and answers how many records
    /// were opened.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_reach",
        level = tracing::Level::INFO,
        skip(self, program, plugin, machine),
        err(Display),
    ))]
    fn reach<P, G, M>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape(program, &self.options.shape, &mut metrics)?;
        let opened = self.walk(&bodies, reach, plugin, machine)?;
        #[cfg(feature = "tracing-debug")]
        ::tracing::debug!(
            records = metrics.records,
            opened,
            "reached what was entered",
        );
        Ok(opened)
    }

    /// Answers what [`Self::reach_ir`] would ask of a machine.
    fn extent_ir<P, G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        let mut counting = Counting::<REGISTERS>::new(*capabilities);
        self.walk(&bodies, reach, plugin, &mut counting)?;
        Ok(Extent {
            records: counting.records(),
            directives: counting.directives(),
            widest: counting.widest(),
        })
    }

    /// Makes whatever `reach` names runnable, from the IR rather than bytes.
    ///
    /// The same walk as [`Self::reach`], reading the program through the trait
    /// instead of decoding a container first. That is what makes
    /// `.rs -> JIT` and `.poly -> JIT` one path: a Rust frontend answers an
    /// [`Program`] and never encodes anything, a PolyASM frontend answers one
    /// that still has its bytes, and this walk cannot tell them apart.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_reach_ir",
        level = tracing::Level::INFO,
        skip(self, program, plugin, machine),
        err(Display),
    ))]
    #[inline]
    fn reach_ir<P, G, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        self.walk(&bodies, reach, plugin, machine)
    }

    /// Makes one program runnable across several machines at once.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "jit_place",
        level = tracing::Level::INFO,
        skip(self, program, plugin, placement, machines, placed),
        err(Display),
    ))]
    #[inline]
    fn place<P, G, L, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [Placed],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        L: Placement + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let mut metrics = Metrics::default();
        let bodies = shape_ir(program, &self.options.shape, &mut metrics)?;
        self.spread(
            program, &bodies, reach, plugin, placement, machines, placed,
        )
    }
}
