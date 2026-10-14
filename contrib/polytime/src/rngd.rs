//! The RNGD card a deployment names, opened as polytime's machine.
//!
//! A runner names the card among the machines a deployment makes available
//! and states where its stage files go and how wide each stage runs. The
//! facade opens the card's machine of `polytime-machine-npu` from those
//! settings, so a combination composes it like any other machine: a warm-up
//! hands it the entries of the records placed on it (`crate::warming`), and
//! [`crate::Runtime::compile`] lowers each of those records whole into its
//! stage set.

use ::alloc::{string::String, sync::Arc};
use ::polytime_core::Result;
pub use ::polytime_machine_npu::RngdMachine;

/// What a deployment states about the RNGD card it lowers onto.
#[derive(Copy, Clone, Debug)]
pub struct Deployment<'a> {
    /// The `.poly` container the stages lower from.
    pub source: &'a [u8],

    /// The wasm-direct-fs root the stage files go to.
    pub store: &'a str,

    /// The directory of the stage sets under that root, one subdirectory
    /// per record.
    pub directory: &'a str,

    /// The PEs each device stage spans.
    pub pes: u32,
}

/// Opens the card's machine for one container under `deployment`.
pub fn open(deployment: &Deployment<'_>) -> Result<RngdMachine> {
    let &Deployment {
        source,
        store,
        directory,
        pes,
    } = deployment;
    let mut machine = RngdMachine::default();
    machine.source = Arc::from(source);
    machine.store = String::from(store);
    machine.directory = String::from(directory);
    machine.pes = pes;
    Ok(machine)
}
