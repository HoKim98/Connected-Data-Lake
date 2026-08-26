//! One ePipe graph against two, on whichever engine loaded this guest.

#![feature(future_join)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;

use wasm_direct_core::{epipe::EPipeCommand, export, result::Result};

/// The measured source, staged by the measurement script.
const SOURCE: &str = "/tmp/edma-race.bin";

/// Moves the source once, so exactly one eDMA is in flight at a time.
///
/// A lone request is the case an eDMA runtime may serve by blocking, because
/// there is no second work whose progress a block would stall.
#[export(namespace = "io", name = "one")]
pub async fn one() -> Result<()> {
    graph(0).await
}

/// Moves the source twice at once, so two eDMAs contend.
///
/// Two requests are the case that must go non-blocking, because blocking on
/// either one stalls the other.
#[export(namespace = "io", name = "two")]
pub async fn two() -> Result<()> {
    let (first, second) = ::core::future::join!(graph(0), graph(1)).await;
    first.and(second)
}

/// Moves the source into the numbered sink through one ePipe graph.
///
/// Both cases live in this one artifact and are picked at run time by their
/// position in the module's ordered work table, so the two runs execute the
/// same bytes and differ only in how many graphs are in flight. The names are
/// chosen so that ordering the table by name and declaring it in source order
/// agree, which is what makes one ordinal name the same work on every engine.
async fn graph(index: u32) -> Result<()> {
    EPipeCommand::new()?
        .eval(&format!(
            "filesrc path={SOURCE} ! filesink path=/tmp/edma-race.out.{index}"
        ))
        .await
}
