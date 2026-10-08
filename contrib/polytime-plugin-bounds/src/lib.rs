//! The check that decides which memory accesses need a bound test.
//!
//! A stop here marks an access for a bound test, and the body stays admitted.
//! An access this check stops is one that carries a bound test when it is
//! lowered; an access it admits is one whose cell is already known to lie
//! inside a window, so the test would compare two constants and the lowering
//! leaves it out. That is what the native lowering's `guard-bounds` decides
//! at every displaced access, and what its `guard-read-only` decides at
//! every store.
//!
//! Two windows alone are addressable. The linear window starts at guest zero
//! and runs for as many bytes as the image is linked with. The private stack
//! sits at the top of the guest space, at its own base, for its own length.
//! An offset outside both, an offset this check fails to place, or a width
//! beyond every buildable test is stopped, and the lowering emits the test.
//!
//! Nothing here accumulates, so [`Guard::settled`] is left as the trait
//! wrote it: this check answers one site at a time and has no figure to act
//! on once a body ends.
//!
//! [`BoundsPlugin`] is a [`Plugin`] over every IR, with the default
//! [`Plugin::transform`]: the IR stays as the frontend wrote it, and every
//! question this check answers is about an offset and a width, which are
//! numbers the asking site already holds. So the check is the `G` of a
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

extern crate std;

mod consts;
mod global;

use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polyasm_format::ir::Program;
use ::polytime_core::Result;
use ::polytime_core::geometry::{guest_address_bytes, stack_base, stack_bytes};
pub use ::polytime_core::plugin::{
    Guard, Plugin, Stop, Stopped, Stretch, Touched,
};
use ::std::string::String;
use ::wasm_direct_core::{error::bail, primitive::BigPrimitive};

pub use crate::consts::DEFAULT_MAX_ACCESS_BYTES;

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
/// address, so every stack access is tested and stopped rather than waved
/// through against a length nothing lends.
#[inline]
fn lent_stack_bytes() -> u64 {
    stack_bytes().map_or(0, u64::from_usize)
}

/// The windows a guest address is admitted into without a test.
///
/// One type is both the declaration of what is tunable and the check that
/// reads it, so a geometry lives in one place alone. The defaults are the
/// geometry the rest of the project already agreed on: `polyasm_format`'s
/// linked heap and the private stack `polytime_core`'s `geometry` asks this
/// run's host for, read rather than restated.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "PolyASM bounds")]
pub struct BoundsPlugin {
    /// Whether an access is asked to carry a bound test at all.
    ///
    /// Off means no test is ever emitted, so every access is lowered bare
    /// and this check admits all of them. On is the ordinary case, where
    /// only an access already inside a window escapes the test.
    #[arg(
        long = "bounds-tested",
        env = "POLYTIME_BOUNDS_TESTED",
        default_value_t = true,
        action = ArgAction::Set,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new(),
    )]
    pub tested: bool,

    /// How many bytes of the linear window a guest addresses.
    ///
    /// The window starts at guest zero, so this is both its length and the
    /// first address past it.
    #[arg(
        long = "bounds-linear-bytes",
        env = "POLYTIME_BOUNDS_LINEAR_BYTES",
        required = true
    )]
    pub linear_bytes: u64,

    /// The lowest guest address the private stack occupies.
    #[arg(
        long = "bounds-stack-base",
        env = "POLYTIME_BOUNDS_STACK_BASE",
        default_value_t = lent_stack_base(),
    )]
    pub stack_base: u64,

    /// How many bytes of private stack a guest addresses.
    #[arg(
        long = "bounds-stack-bytes",
        env = "POLYTIME_BOUNDS_STACK_BYTES",
        default_value_t = lent_stack_bytes(),
    )]
    pub stack_bytes: u64,

    /// The widest access one bound test is built at.
    ///
    /// A test compares a cell's last byte against a window's end, so a width
    /// beyond the lowering's ceiling is one every test misses. Such an access
    /// is stopped.
    #[arg(
        long = "bounds-max-access-bytes",
        env = "POLYTIME_BOUNDS_MAX_ACCESS_BYTES",
        default_value_t = DEFAULT_MAX_ACCESS_BYTES
    )]
    pub max_access_bytes: u32,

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
    pub read_only_bytes: u64,
}

impl BoundsPlugin {
    /// Returns a guard over a window of the stated length.
    ///
    /// The window's length is the one figure this guard leaves to its
    /// caller, so the type carries no `Default`: the polyasm targets define
    /// no heap size, and a guard that filled one in would be checking
    /// accesses against a bound the image states nowhere.
    #[inline]
    pub fn over(linear_bytes: u64) -> Self {
        Self {
            tested: true,
            linear_bytes,
            stack_base: lent_stack_base(),
            stack_bytes: lent_stack_bytes(),
            max_access_bytes: DEFAULT_MAX_ACCESS_BYTES,
            read_only_bytes: 0,
        }
    }

    /// Whether a bound test is buildable at `width`.
    ///
    /// A test names a cell's last byte, which only a positive power-of-two
    /// width up to the widest one the lowering has a ceiling for is placed
    /// at.
    #[inline]
    pub const fn testable(&self, width: u32) -> bool {
        width > 0 && width.is_power_of_two() && width <= self.max_access_bytes
    }

    /// Whether one opcode is one this check has anything to say about.
    ///
    /// An inherent method beside [`Guard`]: stopping an opcode rejects a
    /// body, and this check stops accesses alone. It is here so a lowering
    /// knows which instructions to ask [`Guard::admits_access`] about, and
    /// the answer is read out of the PolyASM registry rather than out of a
    /// table restated here. Both displaced addressing suites carry an address
    /// in their operands, and they alone do.
    #[inline]
    pub fn addresses(&self, opcode: Opcode) -> bool {
        matches!(
            opcode.operand_layout(),
            OperandLayout::AddressOffsetLoad
                | OperandLayout::AddressOffsetStore
                | OperandLayout::AddressGuardedLoad
                | OperandLayout::AddressGuardedStore
                | OperandLayout::AddressIndexedLoad
                | OperandLayout::AddressIndexedStore,
        )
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
    /// store to an address outside this check's reasoning carries the test.
    #[inline]
    fn reaches_read_only(&self, offset: i64, width: u32) -> bool {
        let Ok(at) = u64::try_from(offset) else {
            return true;
        };
        width > 0 && at < self.read_only_bytes
    }

    /// Whether one memory access is lowered without a bound test.
    ///
    /// The inherent spelling of [`Guard::admits_access`]. The trait method and
    /// [`BoundsPlugin::stopped_accesses`] both read it, so what this geometry
    /// admits keeps one meaning, and each of them asks an IR-free question
    /// without naming an IR type.
    #[inline]
    fn access_admitted(&self, touched: Touched) -> bool {
        if !self.tested {
            return true;
        }
        let Stretch::Fixed(span) = touched.stretch else {
            return false;
        };
        let width = u32::from(span.bytes());
        if !self.testable(width) {
            return false;
        }
        self.inside_linear(touched.offset, width)
            || self.inside_stack(touched.offset, width)
    }

    /// Reports which of `accesses` still need a bound test.
    ///
    /// Each access is an offset and a width. The index of every stopped one
    /// is written into `stopped` and the number written is answered, so a
    /// lowering asks once for a whole body and nothing allocates. Writing
    /// stops when `stopped` is full, so the caller's slice is the bound on
    /// the answer.
    #[::wasm_direct_core::tracing::instrument(
        name = "stopped_accesses",
        level = Level::INFO,
    )]
    pub fn stopped_accesses(
        &self,
        accesses: &[Touched],
        stopped: &mut [usize],
    ) -> usize {
        let mut written = 0;
        for (index, touched) in accesses.iter().enumerate() {
            if self.access_admitted(*touched) {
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

impl Guard for BoundsPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Bounds
    }

    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        self.access_admitted(touched)
    }

    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        if !self.tested {
            return true;
        }
        let Stretch::Fixed(span) = touched.stretch else {
            return false;
        };
        let width = u32::from(span.bytes());
        if !self.testable(width) {
            return false;
        }
        !self.reaches_read_only(touched.offset, width)
    }

    /// Answers a stop for the two questions this check answers.
    ///
    /// A stop of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[cfg_attr(
        feature = "tracing-debug",
        ::wasm_direct_core::tracing::instrument(
            name = "stop_bounds",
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
            Stop::Access | Stop::Write => bail!(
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
impl<Ir: Program + ?Sized> Plugin<Ir> for BoundsPlugin {}
