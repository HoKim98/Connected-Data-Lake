//! The admission Plugin, which stops at entry every record the placement gives
//! to another target.
//!
//! A caller asks the placement once about every record and hands the plugin
//! the ordinals of the records the placement gives to another target. The
//! guard stops the entry of each record of that set and admits every other
//! question, so every other record runs on the machines in view while each
//! record of the set stays on the path of its own target. The default set
//! holds zero records and admits every record, and the rewrite half keeps
//! every program as it stands.

#![no_std]

extern crate alloc;

use ::alloc::collections::BTreeSet;

use ::polytime_core::plugin::{Asked, Guard, Plugin};

/// The Plugin of record admission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionPlugin {
    /// The ordinals of the records the placement gives to another target.
    others: BTreeSet<u32>,
}

/// Builds the plugin over the records the placement gives to another target.
impl From<BTreeSet<u32>> for AdmissionPlugin {
    fn from(others: BTreeSet<u32>) -> Self {
        Self { others }
    }
}

/// Stops the entry of every record of the set and admits every other
/// question.
impl Guard for AdmissionPlugin {
    fn admit(&self, asked: Asked<'_>) -> bool {
        !matches!(asked, Asked::Record(record) if self.others.contains(&record))
    }

    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("admission");
    }
}

/// Keeps every program as it stands, the guard half holding the whole work.
impl Plugin for AdmissionPlugin {}
