//! The check that charges a body for the turn it takes.
//!
//! Fuel is a turn, and a price is a separate question. What this crate
//! decides is whether a body runs charged at all, and how deep a call goes
//! and still stays the one turn that charge paid for. It leaves the worth of
//! an instruction to the pricing crate: it reads no opcode and holds no table
//! keyed by one. It also accumulates nothing, so [`Guard::settled`] is left
//! as the trait wrote it: a total is a number, and a number about
//! instructions is a price, which a different crate answers.
//!
//! Metering is a decision about the image, so it holds for every record a
//! site names: every body in a charged image is charged. A check answering it
//! per body would carry state across the boundary the trait draws, and this
//! one carries none, which is why a lowering holds and copies it freely.
//!
//! Two guards in the native lowering are what this stands for. `guard-fuel`
//! is the charge itself, which is why a charged body keeps its own frame
//! rather than opening into its caller: an opened body skips the charge that
//! would be its own.
//! `guard-call-depth` is the other end of the same turn, since a recursion
//! that keeps calling spends one turn forever.
//!
//! [`FuelPlugin`] is a [`Plugin`] over every IR, with the default
//! [`Plugin::transform`]: the IR stays as the frontend wrote it, and a record
//! ordinal, a call depth and a step count are numbers the asking site already
//! holds. So the check is the `G` of a `polytime::Runtime` on its own, or one
//! link of a [`::polytime_core::plugin::ChainPlugin`] pair, and a runtime
//! turns it on by naming it there rather than by asking with a `cfg` whether
//! the check exists. [`FuelPlugin::step_limited`] is the turn that only
//! bounds how many steps a run takes, which is what a reference run stepped
//! under a ceiling asks for.
//!
//! Linked outside every benchmark, in every form: bench targets, `benches`
//! directories and `benchmarks/progressing` all stay clear of this crate. A
//! measurement that carries a check is measuring the check.

#![feature(macro_attr)]
#![no_std]

extern crate std;

mod consts;
mod global;

use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::polyasm_format::ir::Program;
use ::polytime_core::Result;
pub use ::polytime_core::plugin::{Guard, Plugin, Stop, Stopped};
use ::std::string::String;
use ::wasm_direct_core::error::bail;

/// The turn a body is charged for.
///
/// One type is both the declaration of what is tunable and the check that
/// reads it, so a default lives in one place alone. Every field is a decision
/// the build makes, and the guest takes each one as given.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "PolyASM fuel")]
pub struct FuelPlugin {
    /// Whether a body is charged for the turn it takes.
    ///
    /// Off means a body runs unmetered, which is what the lowering emits
    /// when nothing charges it. On means the charge is landed in the body,
    /// and a body that carries a charge is longer than the same body without
    /// one.
    #[arg(
        long = "fuel-metered",
        env = "POLYTIME_FUEL_METERED",
        default_value_t = false,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new(),
    )]
    pub metered: bool,

    /// The call depth at which a turn stops being one turn.
    ///
    /// A call reaching this depth is stopped, so the charge a turn is given
    /// stays out of reach of a recursion that keeps calling. Absence of a
    /// limit is [`None`] rather than the widest value, because the widest
    /// value is a depth a body genuinely reaches and reading it as "no limit"
    /// would leave that one real depth unwritable.
    #[arg(
        long = "fuel-turn-depth-limit",
        env = "POLYTIME_FUEL_TURN_DEPTH_LIMIT"
    )]
    pub turn_depth_limit: Option<u32>,

    /// How many steps a run takes and still stays the one turn it is charged
    /// for.
    ///
    /// A run reaching this count is stopped, so a body that keeps taking its
    /// own jump is stopped rather than stepped forever. Absence is [`None`]
    /// rather than the widest value, for the same reason the depth is: the
    /// widest value is a count a run genuinely reaches, and reading it as "no
    /// limit" would leave that one real count unwritable.
    ///
    /// A backend asks through [`Guard::admits_steps`], which every build that
    /// assembles no check answers `true` to without a comparison. So a run
    /// under no plugin pays nothing for this, which is why a ceiling belongs
    /// here and stays out of the backend that steps.
    #[arg(
        long = "fuel-turn-step-limit",
        env = "POLYTIME_FUEL_TURN_STEP_LIMIT"
    )]
    pub turn_step_limit: Option<u64>,

    /// Whether a charged body still opens into its caller.
    ///
    /// A body opened into its caller skips the charge that would be its own,
    /// so metering stops the opening by default. Naming this says the
    /// caller's charge is accepted as standing for both, which is a choice
    /// about where a turn is charged, leaving what a body costs untouched.
    #[arg(
        long = "fuel-inline-metered",
        env = "POLYTIME_FUEL_INLINE_METERED",
        default_value_t = false,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new(),
    )]
    pub inline_metered: bool,
}

impl Default for FuelPlugin {
    #[inline]
    fn default() -> Self {
        Self {
            metered: false,
            turn_depth_limit: None,
            turn_step_limit: None,
            inline_metered: false,
        }
    }
}

impl FuelPlugin {
    /// Answers the turn that admits `limit` steps of a run and stops the
    /// next one.
    ///
    /// Every other field keeps its default: a body runs unmetered, a call
    /// enters at every depth and a charged body still opens into its caller.
    /// [`Guard::admits_steps`] then answers `taken < limit`.
    #[inline]
    pub const fn step_limited(limit: u64) -> Self {
        Self {
            metered: false,
            turn_depth_limit: None,
            turn_step_limit: Some(limit),
            inline_metered: false,
        }
    }

    /// Whether a body opens into its caller.
    ///
    /// An inherent method beside [`Guard`], because the trait carries no
    /// question about where a body is placed and inlining is exactly that
    /// question. It is still this check's to answer: an opened body is one
    /// that skips its own separate charge.
    #[inline]
    pub const fn admits_inline(&self) -> bool {
        !self.metered || self.inline_metered
    }

    /// Whether one call enters at the depth it would reach.
    ///
    /// The inherent spelling of [`Guard::admits_depth`]. The trait method and
    /// [`FuelPlugin::stopped_depths`] both read it, so what this turn stops
    /// keeps one meaning, and each of them asks an IR-free question without
    /// naming an IR type.
    #[inline]
    const fn depth_admitted(&self, depth: u32) -> bool {
        match self.turn_depth_limit {
            Some(limit) => depth < limit,
            None => true,
        }
    }

    /// Reports which of `depths` this turn stops an entry at.
    ///
    /// The index of each stopped depth is written into `stopped` and the
    /// number written is answered, so a lowering asks once for a whole body
    /// and nothing allocates. Writing stops when `stopped` is full, so the
    /// caller's slice is the bound on the answer.
    #[::wasm_direct_core::tracing::instrument(
        name = "stopped_depths",
        level = Level::INFO,
    )]
    pub fn stopped_depths(
        &self,
        depths: &[u32],
        stopped: &mut [usize],
    ) -> usize {
        let mut written = 0;
        for (index, depth) in depths.iter().enumerate() {
            if self.depth_admitted(*depth) {
                continue;
            }
            let Some(slot) = stopped.get_mut(written) else {
                break;
            };
            *slot = index;
            written += 1;
        }
        written
    }
}

impl Guard for FuelPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Fuel
    }

    #[inline]
    fn admits_unmetered(&self, _record: u32) -> bool {
        !self.metered
    }

    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        self.depth_admitted(depth)
    }

    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        match self.turn_step_limit {
            Some(limit) => taken < limit,
            None => true,
        }
    }

    /// Answers a stop for the two questions this check answers.
    ///
    /// A stop of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[cfg_attr(
        feature = "tracing-debug",
        ::wasm_direct_core::tracing::instrument(
            name = "stop_fuel",
            level = Level::INFO,
            fields(stopped = ?stopped),
            err(Display),
        )
    )]
    fn stopped(&self, stopped: Stopped) -> Result<()> {
        let Stopped { site, stop } = stopped;
        let record = site.function;
        let pc = site.pc;
        match stop {
            Stop::Unmetered | Stop::Depth | Stop::Steps => bail!(
                InvalidInput,
                "{name} stopped {stop:?} in record {record} at pc {pc}",
                name = Guard::name(self),
            ),
            _ => Ok(()),
        }
    }
}

/// The check rewrites nothing, so the IR reaches the backend as the
/// frontend wrote it and this answers every question through [`Guard`].
impl<Ir: Program + ?Sized> Plugin<Ir> for FuelPlugin {}
