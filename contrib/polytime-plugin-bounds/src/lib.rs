//! The check that decides which memory accesses need a bound test.
//!
//! A refusal here is not a rejected body. An access this check refuses is one
//! that must carry a bound test when it is lowered; an access it admits is
//! one whose cell is already known to lie inside a window, so the test would
//! compare two constants and the lowering may leave it out. That is what the
//! native lowering's `guard-bounds` decides at every displaced access, and
//! what its `guard-read-only` decides at every store.
//!
//! Two windows and nothing else are addressable. The linear window starts at
//! guest zero and runs for as many bytes as the image is linked with. The
//! private stack sits at the top of the guest space, at its own base, for its
//! own length. An offset in neither, an offset that cannot be placed at all,
//! or a width no test can be built at is refused, and the lowering emits the
//! test.
//!
//! Nothing here accumulates, so [`Guard::settled`] is left as the trait
//! wrote it: this check answers one site at a time and has no figure to act
//! on once a body ends.
//!
//! Reached through [`Guard`] and not through
//! [`::polytime_core::plugin::Plugin`], because nothing here rewrites the IR:
//! every question this check answers is about an offset and a width, and an
//! offset and a width are numbers the asking site already holds. Naming the
//! write half would have made this crate carry an IR type parameter that
//! every one of its methods ignored. A runtime turns this on by naming
//! [`BoundsPlugin`] in a [`::polytime_core::plugin::ChainPlugin`] pair rather
//! than by asking with a `cfg` whether the check exists.
//!
//! Never linked into a benchmark, in any form. No bench target may name this
//! crate, no `benches` directory may reference it, and it must stay out of
//! `benchmarks/progressing` entirely. A measurement that carries a check is
//! measuring the check.

#![no_std]

extern crate std;

use ::clap::{ArgAction, Parser, builder::BoolishValueParser};
use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polytime_core::Result;
use ::polytime_core::geometry::{guest_address_bytes, stack_base, stack_bytes};
pub use ::polytime_core::plugin::{Guard, Refusal, Refused, Stretch, Touched};
use ::std::string::String;
use ::wasm_direct_core::{error::bail, primitive::BigPrimitive};

pub use crate::consts::DEFAULT_MAX_ACCESS_BYTES;

/// Where this run's private stack begins, as a window field spells it.
///
/// The top of what a guest can name where the host states no stack, which is
/// an address above every window and therefore one no access is admitted at.
/// Paired with [`lent_stack_bytes`] answering zero, it states a guest with no
/// private stack rather than inventing one it was never lent.
#[inline]
fn lent_stack_base() -> u64 {
    stack_base().unwrap_or_else(guest_address_bytes)
}

/// How wide this run's private stack is, as a window field spells it.
///
/// Zero where the host states no stack: a window of no bytes admits no
/// address, so every stack access is tested and refused rather than waved
/// through against a length nothing lends.
#[inline]
fn lent_stack_bytes() -> u64 {
    stack_bytes().map_or(0, u64::from_usize)
}

/// The windows a guest address is admitted into without a test.
///
/// One type is both the declaration of what can be tuned and the check that
/// reads it, so there is no second place a geometry could drift to. The
/// defaults are the geometry the rest of the project already agreed on:
/// `polyasm_format`'s linked heap and the private stack `polytime_core`'s
/// `geometry` asks this run's host for, read rather than restated.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "PolyASM bounds")]
pub struct BoundsPlugin {
    /// Whether an access can be asked to carry a bound test at all.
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

    /// How many bytes of the linear window a guest may address.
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

    /// How many bytes of private stack a guest may address.
    #[arg(
        long = "bounds-stack-bytes",
        env = "POLYTIME_BOUNDS_STACK_BYTES",
        default_value_t = lent_stack_bytes(),
    )]
    pub stack_bytes: u64,

    /// The widest access one bound test can be built at.
    ///
    /// A test compares a cell's last byte against a window's end, so a width
    /// the lowering has no ceiling for is one no test can be built at. Such
    /// an access is refused.
    #[arg(
        long = "bounds-max-access-bytes",
        env = "POLYTIME_BOUNDS_MAX_ACCESS_BYTES",
        default_value_t = DEFAULT_MAX_ACCESS_BYTES
    )]
    pub max_access_bytes: u32,

    /// How many bytes at the foot of the linear window a store may not reach.
    ///
    /// This is the read-only span: constant data the image is linked with,
    /// which a load may name and a store may not. Zero names no such span,
    /// which is what a runtime that has not turned the read-only end on asks
    /// for.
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
    /// There is no `Default`. The window's length is the one figure this
    /// guard cannot pick for a caller: the polyasm targets define no heap
    /// size, so a guard that filled one in would be checking accesses against
    /// a bound nothing in the image ever stated.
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
}

impl BoundsPlugin {
    /// Reads the geometry out of the environment the build is started under.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "bounds_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    #[inline]
    pub fn from_env() -> Self {
        <Self as Parser>::parse_from([env!("CARGO_PKG_NAME")])
    }

    /// Whether a bound test can be built at `width`.
    ///
    /// A test names a cell's last byte, which only a positive power-of-two
    /// width up to the widest one the lowering has a ceiling for can be
    /// placed at.
    #[inline]
    pub const fn testable(&self, width: u32) -> bool {
        width > 0 && width.is_power_of_two() && width <= self.max_access_bytes
    }

    /// Whether one opcode is one this check has anything to say about.
    ///
    /// Not a [`Guard`] method: refusing an opcode rejects a body, and an
    /// opcode is never what this check refuses. It is here so a lowering
    /// knows which instructions to ask [`Guard::admits_access`] about,
    /// and the answer is read out of the PolyASM registry rather than out of
    /// a table restated here. Both displaced addressing suites carry an
    /// address in their operands and nothing else does.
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
    /// An offset this check cannot place is treated as reaching it, so an
    /// address it cannot reason about is never handed a store.
    #[inline]
    fn reaches_read_only(&self, offset: i64, width: u32) -> bool {
        let Ok(at) = u64::try_from(offset) else {
            return true;
        };
        width > 0 && at < self.read_only_bytes
    }

    /// Whether one memory access can be lowered without a bound test.
    ///
    /// The inherent spelling of [`Guard::admits_access`]. The trait method and
    /// [`BoundsPlugin::refused_accesses`] both read it, so what this geometry
    /// admits cannot come to mean two things, and neither of them has to name
    /// an IR type to ask a question that does not depend on one.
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
    /// Each access is an offset and a width. The index of every refused one
    /// is written into `refused` and the number written is answered, so a
    /// lowering asks once for a whole body and nothing allocates. Writing
    /// stops when `refused` is full, so the caller's slice is the bound on
    /// the answer.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "refused_accesses",
        level = tracing::Level::INFO,
        skip(self, accesses, refused),
    ))]
    pub fn refused_accesses(
        &self,
        accesses: &[Touched],
        refused: &mut [usize],
    ) -> usize {
        let mut written = 0;
        for (index, touched) in accesses.iter().enumerate() {
            if self.access_admitted(*touched) {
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

    /// Answers a refusal for the two questions this check answers.
    ///
    /// A refusal of anything else is some other check's, and answering it
    /// here would name this one in a pair that consults both.
    #[inline]
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "refuse_bounds",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn refuse(&self, refused: Refused) -> Result<()> {
        let Refused { site, refusal } = refused;
        let record = site.function;
        let pc = site.pc;
        match refusal {
            Refusal::Access | Refusal::Write => bail!(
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
