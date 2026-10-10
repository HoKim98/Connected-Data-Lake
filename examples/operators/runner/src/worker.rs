//! The worker process: `wasm-direct`'s Polytime lane opens the guest image,
//! places its rows and runs the work once over the frame on standard input.

use std::{io, path::Path};

use wasm_direct_core::dylib::{
    Symbol,
    handle::{GuestWorkHandleExt, TypedGuestWork},
};
use wasm_direct_example_operators_guest::consts::{WORK_NAME, WORK_NAMESPACE};

use crate::Arguments;

/// Runs the guest work of `guest` once over the frame the parent pipes in.
pub fn run(args: &Arguments, guest: &Path) -> io::Result<()> {
    wasm_direct_fs::store::attach(&args.store);
    let lane = args.lane.build().map_err(io::Error::other)?;
    let module = lane.open(guest).map_err(io::Error::other)?;
    let template = module
        .get(&Symbol {
            namespace: WORK_NAMESPACE.to_owned(),
            name: WORK_NAME.to_owned(),
        })
        .map_err(io::Error::other)?;
    let mut instance: TypedGuestWork<(), (), _> = template
        .instantiate()
        .map_err(io::Error::other)?
        .typed()
        .map_err(io::Error::other)?;
    args.runtime
        .clone()
        .try_block_on(async { instance().await })
        .map_err(io::Error::other)
}
