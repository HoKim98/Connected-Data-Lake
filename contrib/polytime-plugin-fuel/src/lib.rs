//! The check that charges a body for the turn it takes.
//!
//! Fuel is a turn, not a price. What this crate decides is whether a body
//! runs charged at all, and how deep a call may go and still be the one turn
//! that charge paid for. It never asks what an instruction is worth, it reads
//! no opcode, and it holds no table keyed by one. It also accumulates
//! nothing, so [`Guard::settled`] is left as the trait wrote it: a total
//! is a number, and a number about instructions is a price. Pricing is a
//! different question, answered by a different crate.
//!
//! Metering is a decision about the image, so whichever record a site names
//! does not narrow it: every body in a charged image is charged. A check
//! that wanted to answer it per body would have to
//! carry state across the boundary the trait draws, and this one carries
//! none, which is why a lowering may hold and copy it freely.
//!
//! Two guards in the native lowering are what this stands for. `guard-fuel`
//! is the charge itself, which is why a charged body may not be opened into
//! its caller: an opened body never reaches the charge that would be
//! its own. `guard-call-depth` is the other end of the same turn, since a
//! recursion that never returns spends one turn forever.
//!
//! Reached through [`Guard`] and not through
//! [`::polytime_core::plugin::Plugin`], because nothing here rewrites the IR:
//! a record ordinal and a call depth are numbers the asking site already
//! holds, and naming the write half would have made this crate carry an IR
//! type parameter that every one of its methods ignored. A runtime turns this
//! on by naming [`FuelPlugin`] in a
//! [`::polytime_core::plugin::ChainPlugin`] pair rather than by asking
//! with a `cfg` whether the check exists.
//!
//! Never linked into a benchmark, in any form. No bench target may name this
//! crate, no `benches` directory may reference it, and it must stay out of
//! `benchmarks/progressing` entirely. A measurement that carries a check is
//! measuring the check.

#![no_std]

extern crate std;

use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::polytime_core::Result;
pub use ::polytime_core::plugin::{Guard, Refusal, Refused};
use ::std::string::String;
use ::wasm_direct_core::error::bail;

/// The turn a body is charged for.
///
/// One type is both the declaration of what can be tuned and the check that
/// reads it, so there is no second place a default could drift to. Every
/// field is a decision the build makes rather than one a guest may make for
/// itself.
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
    /// A call reaching this depth is refused, so the charge a turn is given
    /// cannot be spent by a recursion that never returns. Absence of a limit
    /// is [`None`] rather than the widest value, because the widest value is
    /// a depth a body can genuinely reach and reading it as "no limit" makes
    /// that one real depth unrepresentable.
    #[arg(
        long = "fuel-turn-depth-limit",
        env = "POLYTIME_FUEL_TURN_DEPTH_LIMIT"
    )]
    pub turn_depth_limit: Option<u32>,

    /// How many steps a run may take and still be the one turn it is charged
    /// for.
    ///
    /// A run reaching this count is refused, so a body that never leaves its
    /// own jump is stopped rather than stepped forever. Absence is [`None`]
    /// rather than the widest value, for the same reason the depth is: the
    /// widest value is a count a run can genuinely reach, and reading it as
    /// "no limit" makes that one real count unrepresentable.
    ///
    /// A backend asks through [`Guard::admits_steps`], which every build that
    /// assembles no check answers `true` to without a comparison. So a run
    /// under no plugin pays nothing for this, which is why a ceiling belongs
    /// here and never in the backend that steps.
    #[arg(
        long = "fuel-turn-step-limit",
        env = "POLYTIME_FUEL_TURN_STEP_LIMIT"
    )]
    pub turn_step_limit: Option<u64>,

    /// Whether a charged body may still be opened into its caller.
    ///
    /// A body opened into its caller does not reach the charge that would
    /// are its own, so metering refuses the opening by default. Naming
    /// this says the caller's charge is accepted as standing for both, which
    /// is a choice about where a turn is charged, leaving what a body costs
    /// untouched.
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
    /// Reads the turn out of the environment the build is started under.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "fuel_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    pub fn from_env() -> Self {
        <Self as Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// Whether a body can be opened into its caller.
    ///
    /// Not a [`Guard`] method, because the trait carries no question about
    /// where a body is placed and inlining is exactly that question. It is
    /// still this check's to answer: an opened body is one that will never be
    /// charged separately.
    #[inline]
    pub const fn admits_inline(&self) -> bool {
        !self.metered || self.inline_metered
    }

    /// Whether one call can be entered at the depth it would reach.
    ///
    /// The inherent spelling of [`Guard::admits_depth`]. The trait method and
    /// [`FuelPlugin::refused_depths`] both read it, so what this turn refuses
    /// cannot come to mean two things, and neither of them has to name an IR
    /// type to ask a question that does not depend on one.
    #[inline]
    const fn depth_admitted(&self, depth: u32) -> bool {
        match self.turn_depth_limit {
            Some(limit) => depth < limit,
            None => true,
        }
    }

    /// Reports which of `depths` this turn refuses to be entered at.
    ///
    /// The index of each refused depth is written into `refused` and the
    /// number written is answered, so a lowering asks once for a whole body
    /// and nothing allocates. Writing stops when `refused` is full, so the
    /// caller's slice is the bound on the answer.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "refused_depths",
        level = tracing::Level::INFO,
        skip(self, depths, refused),
    ))]
    pub fn refused_depths(
        &self,
        depths: &[u32],
        refused: &mut [usize],
    ) -> usize {
        let mut written = 0;
        for (index, depth) in depths.iter().enumerate() {
            if self.depth_admitted(*depth) {
                continue;
            }
            let Some(slot) = refused.get_mut(written) else {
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

    /// Answers a refusal for the two questions this check answers.
    ///
    /// A refusal of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "refuse_fuel",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn refuse(&self, refused: Refused) -> Result<()> {
        let Refused { site, refusal } = refused;
        let record = site.function;
        let pc = site.pc;
        match refusal {
            Refusal::Unmetered | Refusal::Depth | Refusal::Steps => bail!(
                InvalidInput,
                "{name} refused {refusal:?} in record {record} at pc {pc}",
                name = Guard::name(self),
            ),
            _ => Ok(()),
        }
    }
}

mod consts;
mod global;
