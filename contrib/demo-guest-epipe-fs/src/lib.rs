//! One ePipe local file read, measured on whichever engine loaded this guest.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;

use wasm_direct_core::{epipe::EPipeCommand, export, result::Result};

/// The measured source: one file every host carries and every engine reaches
/// through the same ePipe graph.
const SOURCE: &str = "/proc/self/stat";

/// The measured sink: the one destination every host carries.
const SINK: &str = "/tmp/demo-guest-epipe-fs.sink";

/// Moves [`SOURCE`] to [`SINK`] through the ePipe graph.
///
/// Both ends are files, so a guest holds no byte itself: what the engine is
/// measured on is how completely it hands one read and one write to the
/// kernel rather than how fast it computes.
#[export(namespace = "epipe", name = "fs")]
pub async fn read_file() -> Result<()> {
    EPipeCommand::new()?
        .eval(&format!("filesrc path={SOURCE} ! filesink path={SINK}"))
        .await
}
