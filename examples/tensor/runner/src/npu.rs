//! The RNGD card composed into a `polytime::Runtime`.
//!
//! The card's machine lowers a record whole into device stages from the
//! calls the record takes, so the composition runs in two passes. The runner
//! states the deployment and the facade opens the card's machine from it. A
//! warm-up steps every work the guest publishes on the facade's stepping
//! lane, and the observer `polytime::warming` makes hands each entry into a
//! record the placement put on the card to the machine. The ahead-of-time
//! backend then lowers each of those records through the machine into its
//! stage set, written under the wasm-direct-fs root the runner names; a
//! record the machine leaves stays stepped, tallied under its cause.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use polytime::backend_aot::{
    AotBackend, JitBackend, object, options::AotBackendOptions,
};
use polytime::core::capability::Capabilities;
use polytime::placement::placement::{Inspected, Journal, Requested};
use polytime::plugin_loops::LoopsPlugin;
use polytime::rngd::{Deployment, RngdMachine};
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use crate::{
    consts::NPU_DIRECTORY,
    place::{Settled, heap_end, proving},
};

/// What one lowering onto the card reads.
pub(crate) struct Lowering<'a> {
    /// Where the placement put every record of the guest.
    pub(crate) settled: &'a Settled,
    /// The loops walk every record is read through.
    pub(crate) loops: &'a LoopsPlugin,
    /// The ahead-of-time compilation the records are lowered under.
    pub(crate) options: &'a AotBackendOptions,
    /// The wasm-direct-fs root the stage files go to.
    pub(crate) store: &'a Path,
    /// The PEs each device stage spans.
    pub(crate) pes: u32,
    /// The most entries of one record a stepped work hands the machine.
    pub(crate) entries: usize,
}

/// Warms the card's machine up on the records placed on it and lowers each
/// of them whole into its stage set.
pub(crate) fn lower(lowering: &Lowering<'_>) -> Result<()> {
    let &Lowering {
        settled,
        loops,
        options,
        store,
        pes,
        entries,
    } = lowering;
    if settled.npu.is_empty() {
        ::wasm_direct_core::tracing::info!(
            "the placement puts zero records on the RNGD card"
        );
        return Ok(());
    }
    let Some(store) = store.to_str() else {
        bail!(
            InvalidInput,
            "the RNGD store {} names no UTF-8 path",
            store.display()
        )
    };
    let machine = Arc::new(Mutex::new(polytime::rngd::open(&Deployment {
        source: &settled.source,
        store,
        directory: NPU_DIRECTORY,
        pes,
    })?));
    if !polytime::observe(polytime::warming(
        Arc::new(settled.image.clone()),
        settled.npu.clone(),
        machine.clone(),
        entries,
    )) {
        bail!(
            ResourceBusy,
            "this process observes its stepped guests through another factory"
        )
    }
    let finished = polytime::warm_up(&settled.source).map_err(|stopped| {
        error!(InvalidData, "the warm-up stops: {stopped}")
    })?;
    let Ok(mut machine) = machine.lock() else {
        bail!(ResourceBusy, "a warm-up left the RNGD machine poisoned")
    };
    let mut image = settled.image.clone();
    let journal = Journal::new();
    let runtime = polytime::Runtime::polyasm(heap_end(&settled.source)?)
        .with_plugin(proving(loops, &image))
        .with_backend(AotBackend::new(
            JitBackend::default()
                .composed::<(&mut RngdMachine,), Inspected<'_, Requested>>(),
            options.clone(),
        ))
        .with_placement(Inspected::over(Requested, &journal));
    runtime.transform(&mut image, &Capabilities::default())?;
    let compiled = runtime.compile(&image, &mut (&mut *machine,))?;
    let shape = object::shape(&compiled.object)?;
    for (cause, records) in &compiled.laid.stopped {
        ::wasm_direct_core::tracing::info!(
            %cause,
            records,
            "records the RNGD machine leaves stepped"
        );
    }
    ::wasm_direct_core::tracing::info!(
        finished,
        placed = settled.npu.len(),
        lowered = shape.records.len(),
        bytes = shape.code_bytes,
        "the RNGD machine lowers records whole into stage sets"
    );
    Ok(())
}
