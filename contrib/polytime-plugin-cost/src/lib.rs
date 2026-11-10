//! The cost Plugin, which charges the machine-neutral price of each record to
//! a ledger.
//!
//! Every question a backend puts to the guard adds its price to the ledger of
//! the record in walk. A record opens its ledger at the entry price, an
//! instruction adds the base price and the price of each family it holds, a
//! read adds the price of its bytes, a write adds the write price beside its
//! bytes, and a call adds the price of each frame of its depth. Every price
//! counts in the price of one integer operation on registers, alike on every
//! machine. Under a budget the guard admits each question while the ledger
//! stays inside the budget, so every record the backend lowers holds
//! `BOUNDED_COST`. The rewrite half keeps every program as it stands.

#![no_std]

mod consts;

use ::core::cell::Cell;

use ::polytime_core::{
    ir::Attributes,
    plugin::{Asked, Guard, Plugin},
};

use self::consts::{BASE, BYTE, DEPTH, ENTRY, FAMILIES, WRITE};

/// The Plugin of machine-neutral cost.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CostPlugin {
    /// The most the ledger of one record holds, where a caller names a budget.
    budget: Option<u64>,
    /// The price the record in walk has spent.
    ledger: Cell<u64>,
}

/// Builds the plugin under the budget a caller names.
impl From<Option<u64>> for CostPlugin {
    fn from(budget: Option<u64>) -> Self {
        let ledger = Cell::default();
        Self { budget, ledger }
    }
}

/// Charges every question to the ledger of its record, and establishes
/// `BOUNDED_COST` of every record under a budget.
impl Guard for CostPlugin {
    fn admit(&self, asked: Asked<'_>) -> bool {
        let price = match asked {
            Asked::Record(_) => {
                self.ledger.set(0);
                ENTRY
            }
            Asked::Instruction(instruction) => {
                let held = instruction.families();
                let paid = FAMILIES.iter().filter(|each| held.contains(each.0));
                paid.fold(BASE, |sum, each| sum + each.1)
            }
            Asked::Read(access) => BYTE * u64::from(access.bytes.count()),
            Asked::Write(access) => {
                WRITE + BYTE * u64::from(access.bytes.count())
            }
            Asked::Depth(depth) => DEPTH * u64::from(depth),
            Asked::Division | Asked::Steps(_) => 0,
        };
        let spent = self.ledger.get().saturating_add(price);
        self.ledger.set(spent);
        self.budget.is_none_or(|budget| spent <= budget)
    }

    fn establish(&self, _record: u32) -> Attributes {
        self.budget
            .map_or(Attributes::empty(), |_| Attributes::BOUNDED_COST)
    }

    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("cost");
    }
}

/// Keeps every program as it stands, the guard half holding the whole work.
impl Plugin for CostPlugin {}
