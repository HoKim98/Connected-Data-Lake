//! One bulk ePipe file-to-file move, measured on whichever engine loaded it.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::format;

use wasm_direct_core::{epipe::EPipeCommand, export, result::Result};

/// The measured source: the bulk file the measurement script stages with `dd`.
const SOURCE: &str = "/tmp/edma-bulk.bin";

/// The measured sink: one destination on the same volume as the source.
const SINK: &str = "/tmp/edma-bulk.out";

/// Moves [`SOURCE`] to [`SINK`] through the ePipe graph.
///
/// A guest holds no byte itself and computes nothing, so every cycle the host
/// spends outside the kernel is a cycle the engine failed to delegate.
#[export(namespace = "epipe", name = "bulk")]
pub async fn move_file() -> Result<()> {
    EPipeCommand::new()?
        .eval(&format!("filesrc path={SOURCE} ! filesink path={SINK}"))
        .await
}
