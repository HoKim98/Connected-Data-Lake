//! Works share one runtime instance. Placement settles its warm-up before
//! the worker runs the measured work.

use std::io;

use clap::Parser;
use wasm_direct_core::dylib::Symbol;
use wasm_direct_core::dylib::handle::{GuestWorkHandleExt, TypedGuestWork};
use wasm_direct_dylib_polytime::{PolytimeLaneBuilder, ResidentPhase};

use crate::Arguments;

/// Runs the guest work until the placement settles, then once more measured.
pub fn run(args: &Arguments) -> io::Result<()> {
    wasm_direct_fs::store::attach(&args.store);
    let mut pool = None;
    wasm_direct_core::try_block_on(async {
        pool = Some(crate::placement::select(args).await);
        Ok(())
    })
    .map_err(io::Error::other)?;
    let (_, devices, excluded) = pool.ok_or_else(|| {
        io::Error::other("device pool discovery returned no result")
    })??;
    polytime_machine_npu::runtime::backend::set_placement_exclusions(excluded)?;
    ::wasm_direct_core::tracing::info!(
        goal = args.goal,
        devices = %devices.join(" "),
        "operators device pool"
    );
    let lane = PolytimeLaneBuilder::try_parse_from([
        "operators-worker",
        "--polytime-mode",
        "aot",
    ])
    .map_err(io::Error::other)?
    .build()
    .map_err(io::Error::other)?;
    let module = lane.open(&args.guest).map_err(io::Error::other)?;
    let template = module
        .get(&Symbol {
            namespace: "operators".to_owned(),
            name: "run".to_owned(),
        })
        .map_err(io::Error::other)?;
    let mut instance: TypedGuestWork<(), (), _> = template
        .instantiate()
        .map_err(io::Error::other)?
        .typed()
        .map_err(io::Error::other)?;
    wasm_direct_core::try_block_on(async {
        loop {
            let phase = module.resident_phase();
            instance().await?;
            if phase == ResidentPhase::Serving
                || module.resident_phase() == ResidentPhase::Cpu
            {
                break;
            }
        }
        Ok(())
    })
    .map_err(io::Error::other)
}
