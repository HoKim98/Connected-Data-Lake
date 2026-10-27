//! Bounds plugin: checks and rewrites PolyASM IR, under the Plugin impl of
//! [`BoundsPlugin`].
//!
//! The check that decides which memory accesses need a bound guard.
//!
//! A stop here marks an access for a bound guard, and the body stays admitted.
//! An access this check stops is one that carries a bound guard when it is
//! lowered; an access it admits is one whose cell is already known to lie
//! inside a window, so the guard would compare two constants and the lowering
//! leaves it out. That is what the native lowering's `guard-bounds` decides
//! at every displaced access, and what its `guard-read-only` decides at
//! every store.
//!
//! Two windows alone are addressable. The linear window starts at guest zero
//! and runs for as many bytes as the image is linked with. The private stack
//! sits at the top of the guest space, at its own base, for its own length.
//! An offset outside both, an offset this check fails to place, or a width
//! beyond every buildable guard is stopped, and the lowering emits the guard.
//!
//! Nothing here accumulates, so [`Guard::settled`] is left as the trait
//! wrote it: this check answers one site at a time and has no figure to act
//! on once a body ends.
//!
//! [`BoundsPlugin`] is a [`Plugin`] over every IR. Its forward IR walk carries
//! integer ranges through arithmetic and branches, and stops a known access
//! outside both windows. The IR stays as the frontend wrote it. Every guard
//! question names an offset and a width, so dynamic addresses keep the window
//! guards selected by those settings. The check is the `G` of a
//! `polytime::Runtime` on its own, or one link of a
//! [`::polytime_core::plugin::ChainPlugin`] pair, and a runtime turns it on
//! by naming it there rather than by asking with a `cfg` whether the check
//! exists.
//!
//! Linked outside every benchmark, in every form: bench targets, `benches`
//! directories and `benchmarks/progressing` all stay clear of this crate. A
//! measurement that carries a check is measuring the check.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;
mod program;
mod scalar;

use ::polyasm_format::ir::Program;
use ::polytime_core::Result;
use ::polytime_core::geometry::{guest_address_bytes, stack_base, stack_bytes};
use ::polytime_core::plugin::{
    Guard, Plugin, Stop, Stopped, Stretch, Touched, Transforming,
};
use ::std::string::String;
use ::wasm_direct_core::clap::{
    self, ArgAction, Parser, builder::BoolishValueParser,
};
use ::wasm_direct_core::{error::bail, primitive::BigPrimitive};

use crate::consts::DEFAULT_MAX_ACCESS_BYTES;

/// Where this run's private stack begins, as a window field spells it.
///
/// The top of what a guest names where the host states no stack, which is an
/// address above every window and therefore one every access misses. Paired
/// with [`lent_stack_bytes`] answering zero, it states a guest with an empty
/// private stack rather than inventing one the host lends nowhere.
#[inline]
fn lent_stack_base() -> u64 {
    stack_base().unwrap_or_else(guest_address_bytes)
}

/// How wide this run's private stack is, as a window field spells it.
///
/// Zero where the host states no stack: a window of no bytes admits no
/// address, so every stack access is guarded and stopped rather than waved
/// through against a length nothing lends.
#[inline]
fn lent_stack_bytes() -> u64 {
    stack_bytes().map_or(0, u64::from_usize)
}

/// The windows a guest address is admitted into without a guard.
///
/// One type is both the declaration of what is tunable and the check that
/// reads it, so a geometry lives in one place alone. The defaults are the
/// geometry the rest of the project already agreed on: `polyasm_format`'s
/// linked heap and the private stack `polytime_core`'s `geometry` asks this
/// run's host for, read rather than restated.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "PolyASM bounds")]
pub struct BoundsPlugin {
    /// Whether an access is asked to carry a bound guard at all.
    ///
    /// Off means no guard is emitted, so every access is lowered bare
    /// and this check admits all of them. On is the ordinary case, where
    /// only an access already inside a window escapes the guard.
    #[arg(
        long = "bounds-guarded",
        env = "POLYTIME_BOUNDS_GUARDED",
        default_value_t = true,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new(),
    )]
    guarded: bool,

    /// How many bytes of the linear window a guest addresses.
    ///
    /// The window starts at guest zero, so this is both its length and the
    /// first address past it.
    #[arg(
        long = "bounds-linear-bytes",
        env = "POLYTIME_BOUNDS_LINEAR_BYTES",
        required = true
    )]
    linear_bytes: u64,

    /// The lowest guest address the private stack occupies.
    #[arg(
        long = "bounds-stack-base",
        env = "POLYTIME_BOUNDS_STACK_BASE",
        default_value_t = lent_stack_base(),
    )]
    stack_base: u64,

    /// How many bytes of private stack a guest addresses.
    #[arg(
        long = "bounds-stack-bytes",
        env = "POLYTIME_BOUNDS_STACK_BYTES",
        default_value_t = lent_stack_bytes(),
    )]
    stack_bytes: u64,

    /// The widest access one bound guard is built at.
    ///
    /// A guard compares a cell's last byte against a window's end, so a width
    /// beyond the lowering's ceiling is one every guard misses. Such an access
    /// is stopped.
    #[arg(
        long = "bounds-max-access-bytes",
        env = "POLYTIME_BOUNDS_MAX_ACCESS_BYTES",
        default_value_t = DEFAULT_MAX_ACCESS_BYTES
    )]
    max_access_bytes: u32,

    /// How many bytes at the foot of the linear window every store stays off.
    ///
    /// This is the read-only span: constant data the image is linked with,
    /// which a load names and a store stays off. Zero names an empty span,
    /// which is what a runtime with the read-only end turned off asks for.
    #[arg(
        long = "bounds-read-only-bytes",
        env = "POLYTIME_BOUNDS_READ_ONLY_BYTES",
        default_value_t = 0
    )]
    read_only_bytes: u64,
}

impl From<u64> for BoundsPlugin {
    /// Answers a guard over a linear window of `linear_bytes` bytes.
    ///
    /// The window's length is the one figure this guard leaves to its
    /// caller, so the type carries no `Default`: the polyasm targets define
    /// no heap size, and a guard that filled one in would be checking
    /// accesses against a bound the image states nowhere.
    #[inline]
    fn from(linear_bytes: u64) -> Self {
        Self {
            guarded: true,
            linear_bytes,
            stack_base: lent_stack_base(),
            stack_bytes: lent_stack_bytes(),
            max_access_bytes: DEFAULT_MAX_ACCESS_BYTES,
            read_only_bytes: 0,
        }
    }
}

impl BoundsPlugin {
    /// Whether a bound guard is buildable at `width`.
    ///
    /// A guard names a cell's last byte, which only a positive power-of-two
    /// width up to the widest one the lowering has a ceiling for is placed
    /// at.
    #[inline]
    const fn guardable(&self, width: u32) -> bool {
        width > 0 && width.is_power_of_two() && width <= self.max_access_bytes
    }

    /// Whether a cell lies wholly inside the linear window.
    #[inline]
    fn inside_linear(&self, offset: i64, width: u32) -> bool {
        let Ok(at) = u64::try_from(offset) else {
            return false;
        };
        match at.checked_add(u64::from(width)) {
            Some(end) => end <= self.linear_bytes,
            None => false,
        }
    }

    /// Whether a cell lies wholly inside the private stack.
    #[inline]
    fn inside_stack(&self, offset: i64, width: u32) -> bool {
        let Ok(at) = u64::try_from(offset) else {
            return false;
        };
        let Some(from) = at.checked_sub(self.stack_base) else {
            return false;
        };
        match from.checked_add(u64::from(width)) {
            Some(end) => end <= self.stack_bytes,
            None => false,
        }
    }

    /// Whether a cell reaches any byte of the read-only span.
    ///
    /// An offset this check fails to place is treated as reaching it, so a
    /// store to an address outside this check's reasoning carries the guard.
    #[inline]
    fn reaches_read_only(&self, offset: i64, width: u32) -> bool {
        let Ok(at) = u64::try_from(offset) else {
            return true;
        };
        width > 0 && at < self.read_only_bytes
    }

    /// The width one fixed access is guarded at, where a guard is buildable
    /// for it.
    ///
    /// A counted run carries its width in a register, and a width beyond
    /// [`BoundsPlugin::guardable`] has no guard, so both answer nothing and
    /// the access is stopped.
    #[inline]
    fn guarded_width(&self, touched: Touched) -> Option<u32> {
        let Stretch::Fixed(span) = touched.stretch else {
            return None;
        };
        let width = u32::from(span.bytes());
        self.guardable(width).then_some(width)
    }
}

impl Guard for BoundsPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Bounds
    }

    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        !self.guarded
            || self.guarded_width(touched).is_some_and(|width| {
                self.inside_linear(touched.offset, width)
                    || self.inside_stack(touched.offset, width)
            })
    }

    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        !self.guarded
            || self.guarded_width(touched).is_some_and(|width| {
                !self.reaches_read_only(touched.offset, width)
            })
    }

    /// Answers a stop for the two questions this check answers.
    ///
    /// A stop of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[::wasm_direct_core::tracing::instrument(
        name = "stop_bounds",
        level = Level::INFO,
        fields(stopped = ?stopped),
        err(Display),
    )]
    fn stopped(&self, stopped: Stopped) -> Result<()> {
        let Stopped { site, stop } = stopped;
        let record = site.function;
        let pc = site.pc;
        match stop {
            Stop::Access | Stop::Write => bail!(
                InvalidInput,
                "{name} stopped {stop:?} in record {record} at pc {pc}",
                name = Guard::name(self),
            ),
            _ => Ok(()),
        }
    }
}

impl<Ir: Program + ?Sized> Plugin<Ir> for BoundsPlugin {
    fn transform(&self, transforming: Transforming<'_, Ir>) -> Result<()> {
        program::analyze(self, transforming.ir)
    }
}
