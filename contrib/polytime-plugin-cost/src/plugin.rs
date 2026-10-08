//! The check that prices one body and stops the one that costs too much.
//!
//! Pricing is a running total, and every [`Guard`] method answers from
//! `&self`, so the total lives in a [`Cell`]: the trait is a predicate over
//! one site, and a price is what those sites add up to. One check prices
//! one body at a time; [`Guard::admits_record`] is what starts a body, and
//! it is what clears the ledger the body before it left behind.
//!
//! The cause of a stop is remembered rather than recomputed, so the answer
//! [`Guard::stopped`] gives names the first thing that went wrong instead of
//! whatever is still wrong by the time it is asked.
//!
//! A price is charged at sites that hand over a typed opcode, a complete
//! memory touch and a depth, and the IR those sites came from stays as the
//! frontend wrote it, so [`CostPlugin`] is a [`Plugin`] with the default
//! [`Plugin::transform`].

use core::cell::Cell;

use ::polyasm_format::ir::Program;
use ::polyasm_format::limits::MAX_EXECUTABLE_FUNCTIONS;
use ::polytime_core::{
    Result,
    plugin::{Guard, Plugin, Stopped, Stretch, Touched},
};
use ::wasm_direct_core::error::bail;

use crate::{class::CostClass, options::CostOptions};

/// Why one body is stopped at its price.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CostCause {
    /// A record outside every image the spec holds, which carries no price.
    Record(u32),

    /// An opcode outside the spec, which carries no price.
    Opcode(u32),

    /// A price past the budget the body is priced under.
    Budget(u64),
}

/// The check that prices what one body does.
#[derive(Clone, Debug, Default)]
pub struct CostPlugin {
    options: CostOptions,
    record: Cell<u32>,
    cause: Cell<Option<CostCause>>,
    spent: Cell<u64>,
}

impl From<CostOptions> for CostPlugin {
    #[inline]
    fn from(options: CostOptions) -> Self {
        Self::new(options)
    }
}

impl CostPlugin {
    /// Prices bodies at the prices `options` names.
    #[inline]
    pub const fn new(options: CostOptions) -> Self {
        Self {
            options,
            record: Cell::new(0),
            cause: Cell::new(None),
            spent: Cell::new(0),
        }
    }

    /// Answers the prices this check charges.
    #[inline]
    pub const fn options(&self) -> &CostOptions {
        &self.options
    }

    /// Answers the record whose price is being read.
    #[inline]
    pub fn record(&self) -> u32 {
        self.record.get()
    }

    /// Answers what the body being priced has accrued so far.
    #[inline]
    pub fn spent(&self) -> u64 {
        self.spent.get()
    }

    /// Answers why this body is stopped, where it is.
    #[inline]
    pub fn cause(&self) -> Option<CostCause> {
        self.cause.get()
    }

    /// Whether what is accrued is still inside the budget.
    ///
    /// A body priced under no ceiling is always inside it, because there is
    /// nothing to be outside of. A ceiling nothing reaches is a different
    /// answer, and the difference is why the field is an [`Option`]: with no
    /// ceiling named, the price is compared against nothing and earns no
    /// stop.
    #[inline]
    pub fn within_budget(&self) -> bool {
        self.options
            .budget
            .is_none_or(|budget| self.spent.get() <= budget)
    }

    /// Forgets what the body being priced accrued, and why it is stopped.
    #[inline]
    pub fn reset(&self) {
        self.cause.set(None);
        self.spent.set(0);
    }

    /// Remembers the first thing that went wrong and nothing after it.
    #[inline]
    fn caused(&self, cause: CostCause) {
        if self.cause.get().is_none() {
            self.cause.set(Some(cause));
        }
    }

    /// Charges `price` and answers whether the body is still admitted.
    ///
    /// The total saturates rather than wrapping, so a body that accrues more
    /// than a [`u64`] holds stays over budget.
    pub fn charge(&self, price: u64) -> bool {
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
    pub fn charge_class(&self, class: CostClass) -> bool {
        self.charge(self.options.price(class))
    }

    /// Prices every opcode of one body into `charges` and answers how many
    /// are written.
    ///
    /// The caller owns the buffer, so a body is priced where nothing
    /// allocates. Each charge is written beside the tag that earned it, and
    /// what the charges sum to is [`CostPlugin::spent`].
    #[::wasm_direct_core::tracing::instrument(
        name = "price_body",
        level = Level::INFO,
        err(Display),
    )]
    pub fn price_body(
        &self,
        tags: &[u32],
        charges: &mut [u64],
    ) -> Result<usize> {
        if charges.len() < tags.len() {
            bail!(
                InvalidInput,
                "cost: {} charges for {} opcodes",
                charges.len(),
                tags.len(),
            )
        }

        for (charge, tag) in charges.iter_mut().zip(tags) {
            let Some(class) = CostClass::of_tag(*tag) else {
                self.caused(CostCause::Opcode(*tag));
                bail!(Unsupported, "cost: opcode {tag} has no price")
            };

            let price = self.options.price(class);
            *charge = price;
            self.charge(price);
        }

        Ok(tags.len())
    }
}

impl Guard for CostPlugin {
    #[inline]
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Cost
    }

    /// Starts pricing one body, charging it for being entered at all.
    ///
    /// A record outside the spec is stopped rather than priced, since a price
    /// for it would be a price for something no image holds.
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

    /// Answers whether a body takes its turn without being charged.
    #[inline]
    fn admits_unmetered(&self, _record: u32) -> bool {
        ::wasm_direct_core::tracing::trace!(
            "cost: record {} asks to run unmetered",
            self.record.get(),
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
    #[cfg_attr(
        feature = "tracing-debug",
        ::wasm_direct_core::tracing::instrument(
            name = "stop_cost",
            level = Level::INFO,
            fields(stopped = ?stopped),
            err(Display),
        )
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
            Some(CostCause::Opcode(opcode)) => bail!(
                Unsupported,
                "cost: record {record} at {pc} names opcode {opcode}, \
                 which has no price",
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

/// The check rewrites nothing, so the IR reaches the backend as the frontend
/// wrote it and this answers every question through [`Guard`].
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
