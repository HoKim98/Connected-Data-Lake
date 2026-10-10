//! Admission plugin: checks and rewrites PolyASM IR, under the Plugin impl
//! of [`AdmissionPlugin`].
//!
//! The check that keeps a lane's hands off the records it leaves to another
//! target.
//!
//! A lane that steps a module asks its placement once about every record and
//! learns which records belong to another target: a record whose request (or
//! a call site inside it) names an accelerator the lane lacks. Those records
//! stop at entry, so the setup code of a module runs on the lane while a
//! marked call stays on the path of the target it names.
//!
//! [`AdmissionPlugin`] is that check under [`Guard`]: it answers
//! [`Guard::admits_record`] from the set of records it denies, and it is a
//! [`Plugin`] over every IR with the default [`Plugin::transform`], so the IR
//! stays as the frontend wrote it. The set is the placement's answer, handed
//! in by whoever asked the placement, and the check reads it alone.
//!
//! The empty set admits every record, which is what a work module runs
//! under; a record capture hands the set its placement left elsewhere.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
mod global;

use ::alloc::collections::BTreeSet;
use ::polyasm_format::{ir::Program, plugin::Role};
use ::polytime_core::plugin::{Guard, Plugin};

/// The records a lane leaves to another target, denied at entry.
///
/// `Clone` because a lane copies its combination when it narrows the guard
/// for a capture, and the default is the check that admits every record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionPlugin {
    /// The records that stop at entry.
    denied: BTreeSet<u32>,
}

impl AdmissionPlugin {
    /// Names the check that denies exactly `denied`.
    ///
    /// `polytime` names this where it narrows a lane's guard for a capture;
    /// every other caller names [`From`].
    #[inline]
    pub const fn denying(denied: BTreeSet<u32>) -> Self {
        Self { denied }
    }
}

impl From<BTreeSet<u32>> for AdmissionPlugin {
    /// Answers the check that denies exactly `denied`.
    #[inline]
    fn from(denied: BTreeSet<u32>) -> Self {
        Self { denied }
    }
}

impl Guard for AdmissionPlugin {
    /// Names the identity role, because admission rewrites and charges
    /// nothing.
    #[inline]
    fn name(&self) -> Role {
        Role::Noop
    }

    /// Admits every record outside the denied set.
    #[inline]
    fn admits_record(&self, record: u32) -> bool {
        !self.denied.contains(&record)
    }
}

impl<Ir: Program + ?Sized> Plugin<Ir> for AdmissionPlugin {}
