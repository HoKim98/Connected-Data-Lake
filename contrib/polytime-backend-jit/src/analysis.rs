//! One program, opened once and rewritten in place.
//!
//! A backend that walked the container bytes at every question read the same
//! instruction stream several times over and had nowhere to put what it
//! learned. This module is the other answer: a program is opened into one
//! flat array of steps and one array of bodies naming ranges over it, the
//! passes rewrite that array, and every later question is asked of the array
//! rather than of the bytes.
//!
//! What each submodule owns is separate on purpose. [`steps`] is the form and
//! the way into it from container bytes; [`ir`] is the way into it from a
//! program that is already decoded; [`passes`] is every rewrite; [`options`]
//! is what a caller may turn off; [`metrics`] is what one compilation did;
//! and [`recording`] is the machine that writes down directives instead of
//! instructions, so a test can read what a backend asked for without an
//! instruction set underneath it.
//!
//! There is no seventh module. A hand-written list of guest bodies stood here
//! once, and a mirror of the guest is a second truth: two statements of the
//! same program are free to drift, and the one that is easier to change is
//! the one that stops being true. What is measured now is the guest itself.

pub mod ir;
pub mod metrics;
pub mod options;
pub mod passes;
pub mod recording;
pub mod steps;

use ::polyasm_format::ir::Program;
use ::polytime_core::Result;

pub use self::{metrics::Metrics, options::ShapeOptions, steps::Bodies};

/// Opens one container's bytes and runs every pass the options ask for.
///
/// The two halves are named apart because only the second is a policy. Opening
/// is the format's answer and cannot be turned off; what the passes do is the
/// caller's, and [`ShapeOptions::inert`] is the answer that decides nothing.
/// A caller measuring what the passes are worth runs this twice with two
/// policies and compares the metrics, which is why they are handed in rather
/// than kept.
///
/// `metrics` is filled whether or not a pass changes anything, so a
/// compilation that saved nothing is told apart from one that never ran.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "shape_bodies",
    level = tracing::Level::INFO,
    skip(program, options, metrics),
    err(Display),
))]
pub fn shape(
    program: &[u8],
    options: &ShapeOptions,
    metrics: &mut Metrics,
) -> Result<Bodies> {
    let mut bodies = Bodies::open(program)?;
    passes::run(passes::Passing {
        bodies: &mut bodies,
        options,
        metrics,
    });
    Ok(bodies)
}

/// Opens one already decoded program and runs every pass the options ask for.
///
/// The same passes over the same form, entered from the other side. A caller
/// holding container bytes has a linker's work to do before there are steps at
/// all; a caller holding a [`Program`] has records whose transfers already
/// name instructions, and going back out to bytes to come in again would be
/// asking the format to state twice what the trait states once.
///
/// It is a second function and not a parameter because the two differ in what
/// they can fail at, and nothing after the opening can tell which way it was
/// entered.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "shape_bodies_from_ir",
    level = tracing::Level::INFO,
    skip(program, options, metrics),
    err(Display),
))]
pub fn shape_ir<P>(
    program: &P,
    options: &ShapeOptions,
    metrics: &mut Metrics,
) -> Result<Bodies>
where
    P: Program + ?Sized,
{
    let mut bodies = Bodies::from_ir(program)?;
    passes::run(passes::Passing {
        bodies: &mut bodies,
        options,
        metrics,
    });
    Ok(bodies)
}
