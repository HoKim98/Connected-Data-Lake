//! The RNGD card composed into a `polytime::Runtime`.
//!
//! The card's machine lowers a record whole into its command image. The
//! runner lends the machine to the runtime, the ahead-of-time backend lowers
//! each record the placement puts on the card through the machine, and the
//! command image lands under the wasm-direct-fs root the runner names; a
//! record the card declines stays stepped.

use std::{fs, path::Path};

use polylogy_graph::placement::Journal;
use polytime::backend_aot::AotBackend;
use polytime::machine_npu::RngdMachine;
use wasm_direct_core::result::Result;

use crate::{
    consts::{NPU_DIRECTORY, NPU_IMAGE},
    place::{Settled, placing},
};

/// What one lowering onto the card reads.
pub(crate) struct Lowering<'a> {
    /// Where the placement put every record of the guest.
    pub(crate) settled: &'a Settled,
    /// The wasm-direct-fs root the command image goes to.
    pub(crate) store: &'a Path,
}

/// Lowers each record the placement puts on the card whole into its command
/// image.
pub(crate) fn lower(lowering: &Lowering<'_>) -> Result<()> {
    let &Lowering { settled, store } = lowering;
    if settled.npu.is_empty() {
        ::wasm_direct_core::tracing::info!(
            "the placement puts zero records on the RNGD card"
        );
        return Ok(());
    }
    let journal = Journal::new();
    let runtime = placing(AotBackend, &journal);
    let mut machine = RngdMachine::try_from(&settled.image)?;
    let laid = runtime.run(&settled.source, &mut [&mut machine])?;
    let image = Vec::<u8>::from(&machine);
    let directory = store.join(NPU_DIRECTORY);
    fs::create_dir_all(&directory)?;
    fs::write(directory.join(NPU_IMAGE), &image)?;
    ::wasm_direct_core::tracing::info!(
        lowered = laid.iter().flatten().count(),
        placed = settled.npu.len(),
        bytes = image.len(),
        "the RNGD machine lowers records whole into its command image"
    );
    Ok(())
}
