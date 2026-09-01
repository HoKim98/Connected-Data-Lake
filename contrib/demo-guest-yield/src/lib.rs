//! Two sleep eDMAs of different length, on whichever engine loaded this guest.

#![feature(type_alias_impl_trait)]
#![no_std]

use core::{hint::black_box, time::Duration};

use wasm_direct_core::{builtins, epipe::EPipeCommand, export, result::Result};

const COMMAND: &str = concat!(
    "filesrc path=",
    env!("EPIPE_FS_SRC"),
    " chunk-size=256KiB ! filesink path=",
    env!("EPIPE_FS_SINK")
);

#[export(namespace = "yield", name = "noop")]
pub async fn noop() -> Result<()> {
    Ok(())
}

#[export(namespace = "yield", name = "yield-now-by-guest")]
pub async fn yield_now_by_guest() -> Result<()> {
    //  ::wasm_direct_core::builtins::time::sleep(::core::time::Duration::from_nanos(1)).await
    ::wasm_direct_core::future::yield_now().await;
    Ok(())
}

#[export(namespace = "yield", name = "yield-now-by-host")]
pub async fn yield_now_by_host() -> Result<()> {
    builtins::time::sleep(Duration::from_nanos(1)).await
}

#[export(namespace = "yield", name = "copy-4kib")]
pub async fn copy_4kib() -> Result<()> {
    const SRC: &[u8] = &[42; 1 << 12];
    let mut dst = [0; 1 << 12];
    black_box(&mut dst).copy_from_slice(black_box(SRC));
    let _ = dst;
    Ok(())
}

#[export(namespace = "yield", name = "regex-stage-1")]
pub async fn regex_stage_1() -> Result<()> {
    // check performance regressions of `3rd/contrib/regex-*`
    let re = black_box(::regex::Regex::new(r"polytime")?);
    let _ = re;
    Ok(())
}

#[export(namespace = "yield", name = "regex-stage-2")]
pub async fn regex_stage_2() -> Result<()> {
    // check performance regressions of `3rd/contrib/regex-*`
    let re = black_box(::regex::Regex::new(r"polytime")?);

    const SRC: &str = include_str!("../../../Cargo.toml");
    let count = black_box(re.captures_iter(black_box(SRC)).count());
    let _ = count;
    Ok(())
}

#[export(namespace = "yield", name = "epipe-stage-1")]
pub async fn epipe_stage_1() -> Result<()> {
    let command = black_box(EPipeCommand::new())?;
    let _ = command;
    Ok(())
}

#[export(namespace = "yield", name = "epipe-stage-2")]
pub async fn epipe_stage_2() -> Result<()> {
    let command = black_box(EPipeCommand::new())?;
    command.eval(COMMAND).await
}
