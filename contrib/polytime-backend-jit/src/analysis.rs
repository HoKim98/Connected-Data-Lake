//! What a backend decides about PolyASM before any machine hears of it.
//!
//! Transplanted from `polytime-analysis`, which left the workspace. It sits
//! under the walk it feeds: this crate's [`crate::walk`] is the one reader
//! that turns what the passes left into directives, and the other backends
//! read the shaped form through this module rather than through a crate of
//! its own.
//!
//! Every backend makes the same decisions about a body, whether its frame can
//! go, whether a jump reaches anything a jump does not already reach, whether a
//! loop is tested at the wrong end, whether a load asks memory for something a
//! register already holds. None of those decisions names a machine, so none of
//! them belongs to one backend. They live here, and the four backends direct a
//! machine with what this crate answered.
//!
//! A program is opened exactly once, into the step form [`steps`] describes:
//! one flat array of steps and one table of bodies naming ranges over it. A
//! pass never moves a step. It clears a step's liveness, retargets a transfer
//! at another step's index, or replaces a step in place, so nothing has a
//! position until a backend walks what survived.
//!
//! [`scenarios`] and [`recording`] are here for the same reason the passes
//! are: every backend and every machine wants the same guest bodies to test
//! against, and the same way to see what is directed. Neither is behind a
//! feature and neither can be put behind one: a `cfg` is branching, and an
//! unreferenced `pub` item costs a production image nothing.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

pub mod ir;
pub mod metrics;
pub mod options;
pub mod passes;
pub mod recording;
pub mod scenarios;
pub mod steps;

pub use ::polyasm_format::ir::Program;
pub use ::polytime_core::Result;

pub use self::{metrics::Metrics, options::ShapeOptions, steps::Bodies};

/// Opens one program and shapes it the way `options` asks.
///
/// This is the whole of what a backend asks of this crate: what comes back is
/// the body a machine should be directed with, and what the passes did.
#[::tracing::instrument(
    name = "shape",
    level = tracing::Level::INFO,
    skip(program, options, metrics),
    err(Display),
)]
pub fn shape(
    program: &[u8],
    options: &ShapeOptions,
    metrics: &mut Metrics,
) -> Result<Bodies> {
    let mut bodies = Bodies::open(program)?;
    passes::run(&mut bodies, options, metrics);
    bodies.mark_landings();
    ::tracing::debug!(
        records = metrics.records,
        steps_in = metrics.steps_in,
        steps_out = metrics.steps_out,
        "shaped a program",
    );
    Ok(bodies)
}

/// Opens one program that is an IR rather than bytes, and shapes it the same
/// way.
///
/// The other beginning of the one path. What comes back is what [`shape`]
/// answers for the same program, so a backend that walks this never learns
/// whether a frontend encoded anything.
#[::tracing::instrument(
    name = "shape_ir",
    level = tracing::Level::INFO,
    skip(program, options, metrics),
    err(Display),
)]
pub fn shape_ir(
    program: &(impl Program + ?Sized),
    options: &ShapeOptions,
    metrics: &mut Metrics,
) -> Result<Bodies> {
    let mut bodies = Bodies::from_ir(program)?;
    passes::run(&mut bodies, options, metrics);
    bodies.mark_landings();
    Ok(bodies)
}
