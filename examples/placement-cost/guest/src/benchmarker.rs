//! One `placement` work of a native guest library run once through
//! `wasm-direct bench`, with its request on standard input and its
//! observations in a fresh directory.

use alloc::{format, vec::Vec};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    consts::benchmarker::{BENCHMARKER_OUTPUT, NAMESPACE, OBSERVATIONS},
    files,
};

/// Runs the work `name` of `guest` once through the benchmarker
/// `wasm_direct` in a fresh directory under `root`, with the bytes `request`
/// builds from that directory and its observation file on the work's
/// standard input, then copies the observations to `sink`; answers the
/// directory.
pub fn run(
    wasm_direct: &Path,
    guest: &Path,
    name: &str,
    root: &Path,
    request: impl FnOnce(PathBuf, PathBuf) -> Result<Vec<u8>>,
    sink: &mut dyn Write,
) -> Result<PathBuf> {
    let directory = files::fresh_directory(root, name)?;
    let observations = directory.join(OBSERVATIONS);
    let request = request(directory.clone(), observations.clone())?;
    let mut child = Command::new(wasm_direct)
        .arg("bench")
        .arg(guest)
        .args(["--namespace", NAMESPACE, "--name"])
        .arg(format!("^{name}$"))
        .arg("--oneshot")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(File::create_new(
            directory.join(BENCHMARKER_OUTPUT),
        )?))
        .stderr(Stdio::inherit())
        .spawn()?;
    match child.stdin.take() {
        Some(mut input) => input.write_all(&request)?,
        None => bail!(Other, "the benchmarker took zero standard input"),
    }
    let status = child.wait()?;
    if !status.success() {
        bail!(Other, "the benchmarker ends with {status}")
    }
    io::copy(&mut File::open(&observations)?, sink)?;
    sink.flush()?;
    Ok(directory)
}
