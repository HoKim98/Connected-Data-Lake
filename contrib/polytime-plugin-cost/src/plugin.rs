//! The check that prices one body and refuses the one that costs too much.
//!
//! Pricing is a running total, and every [`Guard`] method answers from
//! `&self`, so the total lives in a [`Cell`]: the trait is a predicate over
//! one site, and a price is what those sites add up to. One check prices
//! one body at a time; [`Guard::admits_record`] is what starts a body, and
//! it is what clears the ledger the body before it left behind.
//!
//! A refusal is remembered rather than recomputed, so the answer
//! [`Guard::refuse`] gives names the first thing that went wrong instead of
//! whatever is still wrong by the time it is asked.
//!
//! Read through [`Guard`] and not through
//! [`::polytime_core::plugin::Plugin`]: a price is charged at sites that hand
//! over a typed opcode, a complete memory touch and a depth, and nothing here
//! rewrites the IR those sites came from.

use core::cell::Cell;

use ::polyasm_format::limits::MAX_EXECUTABLE_FUNCTIONS;
use ::polytime_core::{
    Result,
    plugin::{Guard, Refused, Stretch, Touched},
};
use ::wasm_direct_core::error::bail;

use crate::{class::CostClass, options::CostOptions};

/// Why one body is refused its price.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CostRefusal {
    /// A record no image can hold, which is not a thing to price.
    Record(u32),

    /// An opcode the spec does not name, which has no price.
    Opcode(u32),

    /// A price the body's budget does not cover.
    Budget(u64),
}

/// The check that prices what one body does.
#[derive(Clone, Debug, Default)]
pub struct CostPlugin {
    options: CostOptions,
    record: Cell<u32>,
    refusal: Cell<Option<CostRefusal>>,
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
            refusal: Cell::new(None),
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

    /// Answers why this body is refused, if it is.
    #[inline]
    pub fn refusal(&self) -> Option<CostRefusal> {
        self.refusal.get()
    }

    /// Whether what is accrued is still inside the budget.
    ///
    /// A body priced under no ceiling is always inside it, because there is
    /// nothing to be outside of. That is not the same answer as a ceiling
    /// nothing reaches, and the difference is why the field is an
    /// [`Option`]: with no ceiling named, no comparison is made and no
    /// refusal can be earned for the price.
    #[inline]
    pub fn within_budget(&self) -> bool {
        self.options
            .budget
            .is_none_or(|budget| self.spent.get() <= budget)
    }

    /// Forgets what the body being priced accrued, and why it is refused.
    #[inline]
    pub fn reset(&self) {
        self.refusal.set(None);
        self.spent.set(0);
    }

    /// Remembers the first thing that went wrong and nothing after it.
    #[inline]
    fn refused(&self, refusal: CostRefusal) {
        if self.refusal.get().is_none() {
            self.refusal.set(Some(refusal));
        }
    }

    /// Charges `price` and answers whether the body is still admitted.
    ///
    /// The total saturates rather than wrapping, so a body cannot buy itself
    /// back under budget by accruing more than a [`u64`] holds.
    pub fn charge(&self, price: u64) -> bool {
        let spent = self.spent.get().saturating_add(price);
        self.spent.set(spent);

        #[cfg(feature = "tracing")]
        ::tracing::trace!(
            "cost: record {} charged {price}, spent {spent}",
            self.record.get(),
        );

        let Some(budget) = self.options.budget else {
            return true;
        };
        if spent <= budget {
            return true;
        }

        #[cfg(feature = "tracing")]
        ::tracing::warn!(
            "cost: record {} spent {spent} over a budget of {budget}",
            self.record.get(),
        );

        self.refused(CostRefusal::Budget(spent));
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
    /// The caller owns the buffer, so a body can be priced where nothing
    /// allocates. Each charge is written beside the tag that earned it, and
    /// what the charges sum to is [`CostPlugin::spent`].
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "price_body",
        level = tracing::Level::INFO,
        skip(self, tags, charges),
        err(Display),
    ))]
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
            let class = match CostClass::of_tag(*tag) {
                Some(class) => class,
                None => {
                    self.refused(CostRefusal::Opcode(*tag));
                    bail!(Unsupported, "cost: opcode {tag} has no price")
                }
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
    /// A record the spec cannot name is refused rather than priced, since a
    /// price for it would be a price for something no image holds.
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        self.record.set(record);
        self.reset();

        match usize::try_from(record) {
            Ok(index) if index < MAX_EXECUTABLE_FUNCTIONS => {
                self.charge(self.options.entry_price)
            }
            _ => {
                #[cfg(feature = "tracing")]
                ::tracing::warn!(
                    "cost: record {record} is not one the spec names",
                );

                self.refused(CostRefusal::Record(record));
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
    /// Where a body reads is not what it pays for; how much it reads is. A
    /// counted run has no compile-time byte count, so its opcode pays the
    /// fixed memory price and this per-byte part charges nothing invented.
    #[inline]
    fn admits_access(&self, touched: Touched) -> bool {
        let bytes = match touched.stretch {
            Stretch::Fixed(span) => u32::from(span.bytes()),
            Stretch::Run(_) => 0,
        };
        self.charge(self.options.access_price(bytes))
    }

    /// Answers whether a body may take its turn without being charged.
    #[inline]
    fn admits_unmetered(&self, _record: u32) -> bool {
        #[cfg(feature = "tracing")]
        ::tracing::trace!(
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
    /// A counted run still pays the store surcharge, but no per-byte price is
    /// fabricated for a count that exists only in a runtime register.
    #[inline]
    fn admits_write(&self, touched: Touched) -> bool {
        let bytes = match touched.stretch {
            Stretch::Fixed(span) => u32::from(span.bytes()),
            Stretch::Run(_) => 0,
        };
        self.charge(self.options.store_price(bytes))
    }

    /// Charges one division.
    #[inline]
    fn admits_division(&self) -> bool {
        self.charge_class(CostClass::Division)
    }

    /// Answers the refusal this body earned, naming what earned it.
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "refuse_cost",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    #[inline]
    fn refuse(&self, refused: Refused) -> Result<()> {
        let record = refused.site.function;
        let pc = refused.site.pc;
        match self.refusal.get() {
            Some(CostRefusal::Record(named)) => bail!(
                InvalidInput,
                "cost: record {record} at {pc} names record {named}, \
                 which the spec does not hold",
            ),
            Some(CostRefusal::Opcode(opcode)) => bail!(
                Unsupported,
                "cost: record {record} at {pc} names opcode {opcode}, \
                 which has no price",
            ),
            Some(CostRefusal::Budget(spent)) => bail!(
                QuotaExceeded,
                "cost: record {record} at {pc} spent {spent}, which is over \
                 the budget it is priced under",
            ),
            None => Ok(()),
        }
    }
}
