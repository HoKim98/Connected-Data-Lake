//! The check that prices one body and stops the one that costs too much.
//!
//! Pricing is a running total, and every [`Guard`] method answers from
//! `&self`, so the total lives in a [`Cell`]: the trait is a predicate over
//! one site, and a price is what those sites add up to. One check prices
//! one body at a time; [`Guard::admits_record`] is what starts a body, and
//! it is what clears the ledger the body before it left behind.
//!
//! The cause of a stop is remembered at the site that earns it, so
//! [`Guard::stopped`] names the first thing that went wrong.
//!
//! A price is charged at sites that hand over a typed opcode, a complete
//! memory touch and a depth, and the IR those sites came from stays as the
//! frontend wrote it, so [`CostPlugin`] is a [`Plugin`] with the default
//! [`Plugin::transform`].

use core::cell::Cell;

use ::polyasm_format::{ir::Program, limits::MAX_EXECUTABLE_FUNCTIONS};
use ::polytime_core::{
    Result,
    plugin::{Guard, Plugin, Stopped, Stretch, Touched},
};
use ::wasm_direct_core::error::bail;

use crate::{class::CostClass, options::CostOptions};

/// Why one body is stopped at its price.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CostCause {
    /// A record outside every image the spec holds, which stops unpriced.
    Record(u32),

    /// A price past the budget the body is priced under.
    Budget(u64),
}

/// The check that prices what one body does.
///
/// Every price is a setting, a field read through the `clap` derive (each
/// with a long flag, an environment variable and a default) or through
/// [`Default`]; the ledger beside the prices starts empty in both.
#[derive(Clone, Debug, Default, ::clap::Parser)]
#[command(name = "polytime-plugin-cost")]
pub struct CostPlugin {
    /// Every price one body is charged, and the budget it is charged against.
    #[command(flatten)]
    options: CostOptions,

    /// The record being priced.
    #[arg(skip)]
    record: Cell<u32>,

    /// The first thing the body being priced went wrong on.
    #[arg(skip)]
    cause: Cell<Option<CostCause>>,

    /// What the body being priced has spent so far.
    #[arg(skip)]
    spent: Cell<u64>,
}

impl CostPlugin {
    /// Clears the total and the cause of the body being priced.
    #[inline]
    pub(crate) fn reset(&self) {
        self.cause.set(None);
        self.spent.set(0);
    }

    /// Remembers the first cause a body earns and keeps it.
    #[inline]
    fn caused(&self, cause: CostCause) {
        if self.cause.get().is_none() {
            self.cause.set(Some(cause));
        }
    }

    /// Charges `price` and answers whether the body is still admitted.
    ///
    /// The total saturates at [`u64::MAX`], so a body that accrues past it
    /// stays over budget.
    #[inline]
    pub(crate) fn charge(&self, price: u64) -> bool {
        let spent = self.spent.get().saturating_add(price);
        self.spent.set(spent);

        ::wasm_direct_core::tracing::trace!(
            "cost: record {} charged {price}, spent {spent}",
            self.record.get(),
        );

        let Some(budget) = self.options.budget else {
            return true;
        };
        if spent <= budget {
            return true;
        }

        ::wasm_direct_core::tracing::warn!(
            "cost: record {} spent {spent} over a budget of {budget}",
            self.record.get(),
        );

        self.caused(CostCause::Budget(spent));
        false
    }

    /// Charges one instruction of `class` and answers whether the body is
    /// still admitted.
    #[inline]
    pub(crate) fn charge_class(&self, class: CostClass) -> bool {
        self.charge(self.options.price(class))
    }
}

impl Guard for CostPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Cost
    }

    /// Starts pricing one body, charging it for being entered at all.
    ///
    /// A record at or past [`MAX_EXECUTABLE_FUNCTIONS`] lies outside every
    /// image, so it stops with [`CostCause::Record`].
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        self.record.set(record);
        self.reset();

        match usize::try_from(record) {
            Ok(index) if index < MAX_EXECUTABLE_FUNCTIONS => {
                self.charge(self.options.entry_price)
            }
            _ => {
                ::wasm_direct_core::tracing::warn!(
                    "cost: record {record} lies outside the spec",
                );

                self.caused(CostCause::Record(record));
                false
            }
        }
    }

    /// Charges one instruction at the price of the class it falls in.
    #[inline]
    fn admits_opcode(
        &self,
        opcode: ::polyasm_format::executable::Opcode,
    ) -> bool {
        self.charge_class(CostClass::of_opcode(opcode))
    }

    /// Charges one fixed access for the bytes its span names.
    ///
    /// A body pays for how much it reads, wherever it reads.
    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        self.charge(self.options.access_price(fixed_bytes(touched)))
    }

    /// Answers whether a body takes its turn uncharged.
    #[inline]
    fn admits_unmetered(&self, record: u32) -> bool {
        ::wasm_direct_core::tracing::trace!(
            "cost: record {record} asks to run unmetered",
        );

        self.options.unmetered
    }

    /// Charges one call for the frame it would reach.
    #[inline]
    fn admits_depth(&self, depth: u32) -> bool {
        self.charge(self.options.frame_price(depth))
    }

    /// Charges one store for its fixed span, and for being a store.
    ///
    /// A counted run pays the store surcharge alone.
    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        self.charge(self.options.store_price(fixed_bytes(touched)))
    }

    /// Charges one division.
    #[inline]
    fn admits_division(&self) -> bool {
        self.charge_class(CostClass::Division)
    }

    /// Answers the stop this body earned, naming what earned it.
    #[inline]
    #[::wasm_direct_core::tracing::instrument(
        name = "stop_cost",
        level = Level::INFO,
        fields(stopped = ?stopped),
        err(Display),
    )]
    fn stopped(&self, stopped: Stopped) -> Result<()> {
        let record = stopped.site.function;
        let pc = stopped.site.pc;
        match self.cause.get() {
            Some(CostCause::Record(named)) => bail!(
                InvalidInput,
                "cost: record {record} at {pc} names record {named}, \
                 outside every image the spec holds",
            ),
            Some(CostCause::Budget(spent)) => bail!(
                QuotaExceeded,
                "cost: record {record} at {pc} spent {spent}, which is over \
                 the budget it is priced under",
            ),
            None => Ok(()),
        }
    }
}

/// The IR reaches the backend as the frontend wrote it, and this check answers
/// every question through [`Guard`].
impl<Ir: Program + ?Sized> Plugin<Ir> for CostPlugin {}

/// Answers the bytes one access names in its row.
///
/// A counted run carries its byte count in a runtime register alone, so its
/// opcode pays the fixed memory price and its per-byte part charges zero.
#[inline]
fn fixed_bytes(touched: Touched) -> u32 {
    match touched.stretch {
        Stretch::Fixed(span) => u32::from(span.bytes()),
        Stretch::Run(_) => 0,
    }
}
