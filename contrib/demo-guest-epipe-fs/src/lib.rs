//! One ePipe local file copy. The source is staged and the sink checked by
//! `benchmarks/progressing/epipe-local-io.sh`.

#![feature(type_alias_impl_trait)]
#![no_std]

use wasm_direct_core::{export, result::Result};

#[cfg(epipe_fs_pair)]
use wasm_direct_core::epipe::EPipeCommand;

/// The copy this guest performs, named by the invocation that staged it.
///
/// `build.rs` sets `epipe_fs_pair` only when the invocation exported both
/// paths, so the constant exists exactly when it can name real files.
#[cfg(epipe_fs_pair)]
const COMMAND: &str = concat!(
    "filesrc path=",
    env!("EPIPE_FS_SRC"),
    " chunk-size=256KiB ! filesink path=",
    env!("EPIPE_FS_SINK")
);

#[export(namespace = "epipe", name = "fs")]
pub async fn read_file() -> Result<()> {
    #[cfg(epipe_fs_pair)]
    {
        EPipeCommand::new()?.eval(COMMAND).await
    }
    #[cfg(not(epipe_fs_pair))]
    {
        ::wasm_direct_core::error::bail!(
            InvalidInput,
            "EPIPE_FS_SRC and EPIPE_FS_SINK name the files this guest copies; the benchmark invocation exports them before it builds the guest"
        )
    }
}
