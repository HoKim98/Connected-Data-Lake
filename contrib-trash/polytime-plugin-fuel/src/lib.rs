//! Fuel plugin: checks and rewrites PolyASM IR, under the Plugin impl of
//! [`FuelPlugin`].
//!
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
//! [`Plugin::transform`] setting. An optional static limit walks the known
//! called-record graph and bounds the depth of defined bodies before lowering.
//! The IR stays as the frontend wrote it. The check is the `G` of a
//! `polytime::Runtime` on its own, or one
//! link of a [`::polytime_core::plugin::ChainPlugin`] pair, and a runtime
//! turns it on by naming it there rather than by asking with a `cfg` whether
//! the check exists. A turn that bounds only how many steps a run takes is
//! [`FuelPlugin::turn_step_limit`] with every other field at its default.
//!
//! Linked outside every benchmark, in every form: bench targets, `benches`
//! directories and `benchmarks/progressing` all stay clear of this crate. A
//! measurement that carries a check is measuring the check.

#![feature(macro_attr)]
#![no_std]

extern crate std;

mod consts;
mod global;

use ::polyasm_format::ir::{Program, Site};
use ::polytime_core::Result;
use ::polytime_core::plugin::{Guard, Plugin, Stop, Stopped, Transforming};
use ::std::{string::String, vec, vec::Vec};
use ::wasm_direct_core::clap::{
    self, ArgAction, Parser, builder::BoolishValueParser,
};
use ::wasm_direct_core::error::bail;

/// The turn a body is charged for.
///
/// One type is both the declaration of what is tunable and the check that
/// reads it, so a default lives in one place alone. Every field is a decision
/// the build makes, and the guest takes each one as given.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Parser)]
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
    metered: bool,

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
    turn_depth_limit: Option<u32>,

    /// The largest depth of defined bodies in the known call graph.
    ///
    /// A root body counts as one frame. Cycles exceed every finite limit.
    /// Bodyless environment bindings stay outside this guest frame count;
    /// the ordinary depth guard also applies when a run enters a call.
    #[arg(
        long = "fuel-static-depth-limit",
        env = "POLYTIME_FUEL_STATIC_DEPTH_LIMIT"
    )]
    static_depth_limit: Option<u32>,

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
    turn_step_limit: Option<u64>,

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
    inline_metered: bool,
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
        self.turn_depth_limit.is_none_or(|limit| depth < limit)
    }

    #[inline]
    fn admits_steps(&self, taken: u64) -> bool {
        self.turn_step_limit.is_none_or(|limit| taken < limit)
    }

    /// Answers a stop for the two questions this check answers.
    ///
    /// A stop of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[::wasm_direct_core::tracing::instrument(
        name = "stop_fuel",
        level = Level::INFO,
        fields(stopped = ?stopped),
        err(Display),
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

/// Bounds the known called-record graph when the caller supplies a limit.
impl<Ir: Program + ?Sized> Plugin<Ir> for FuelPlugin {
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        let Some(limit) = self.static_depth_limit else {
            return Ok(());
        };
        let ir = transforming.ir;
        let count = ir.records() as usize;
        let mut parents = vec![Vec::new(); count];
        let mut remaining = vec![0usize; count];
        let mut depth = vec![0u32; count];
        for ordinal in 0..ir.records() {
            let Some(record) = ir.record(ordinal) else {
                bail!(InvalidInput, "fuel call graph record {ordinal} is absent");
            };
            if record.ordinal != ordinal || record.steps != ir.length(ordinal) {
                bail!(InvalidInput, "fuel call graph record {ordinal} has inconsistent extent");
            }
            if record.steps == 0 {
                continue;
            }
            depth[ordinal as usize] = 1;
            for index in 0..record.steps {
                let Some(callee) = ir.callee(Site { record: ordinal, index }) else {
                    continue;
                };
                let Some(target) = ir.record(callee) else {
                    bail!(InvalidInput, "fuel call graph target {callee} is absent");
                };
                if callee >= ir.records() || target.ordinal != callee {
                    bail!(InvalidInput, "fuel call graph target {callee} has inconsistent identity");
                }
                if target.steps > 0 {
                    parents[callee as usize].push(ordinal);
                    remaining[ordinal as usize] += 1;
                }
            }
        }
        let mut ready: Vec<usize> = remaining.iter().enumerate()
            .filter_map(|(ordinal, &calls)| (calls == 0).then_some(ordinal)).collect();
        let mut settled = 0usize;
        while let Some(ordinal) = ready.pop() {
            if depth[ordinal] > limit {
                bail!(InvalidInput, "fuel static depth {} exceeds {limit} at record {ordinal}", depth[ordinal]);
            }
            settled += 1;
            for &parent in &parents[ordinal] {
                let parent = parent as usize;
                depth[parent] = depth[parent].max(depth[ordinal].saturating_add(1));
                remaining[parent] -= 1;
                if remaining[parent] == 0 {
                    ready.push(parent);
                }
            }
        }
        if settled != count {
            bail!(InvalidInput, "fuel call graph contains a cycle under static depth limit {limit}");
        }
        Ok(())
    }
}
