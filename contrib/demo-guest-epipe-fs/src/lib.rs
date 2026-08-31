//! One ePipe local file copy. The source is staged and the sink checked by
//! `benchmarks/progressing/epipe-local-io.sh`.

#![feature(type_alias_impl_trait)]
#![no_std]

use wasm_direct_core::{epipe::EPipeCommand, export, result::Result};

const COMMAND: &str = concat!(
    "filesrc path=",
    env!("EPIPE_FS_SRC"),
    " chunk-size=256KiB ! filesink path=",
    env!("EPIPE_FS_SINK")
);

#[export(namespace = "epipe", name = "fs")]
pub async fn read_file() -> Result<()> {
    EPipeCommand::new()?.eval(COMMAND).await
}
