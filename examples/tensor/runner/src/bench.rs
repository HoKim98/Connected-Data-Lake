//! The measurement through `wasm-direct bench`: the runtime opens the guest
//! artifact on the lane of its kind and times every selected work.

use std::{
    fs::File,
    path::{self, Path},
    process::{Command, Stdio},
};

use wasm_direct_core::{error::bail, result::Result};
use wasm_direct_example_tensor_guest::consts::NAMESPACE;

use crate::{
    consts::{EDMA_KIND, WASM_DIRECT_FEATURES, WASM_DIRECT_MANIFEST},
    works,
};

/// The programs that time the guest.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Launcher<'a> {
    /// Cargo program that builds `wasm-direct`.
    pub(crate) cargo: &'a Path,
    /// Cargo target directory of `wasm-direct`, from the repository root.
    pub(crate) target_dir: &'a Path,
    /// A `wasm-direct` binary in place of the build.
    pub(crate) wasm_direct: Option<&'a Path>,
}

/// The settings of one measurement.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Bench<'a> {
    /// The guest artifact.
    pub(crate) guest: &'a Path,
    /// Works to time.
    pub(crate) works: &'a [String],
    /// Samples criterion collects for every work.
    pub(crate) sample_size: usize,
    /// How long criterion warms one work up for.
    pub(crate) warmup_time: &'a str,
    /// How long criterion measures one work for.
    pub(crate) measurement_time: &'a str,
    /// The directory receiving the criterion records.
    pub(crate) records: &'a Path,
}

impl Launcher<'_> {
    /// Times `bench` and writes the benchmarker's report to `output`.
    pub(crate) fn run(&self, bench: &Bench<'_>, output: &Path) -> Result<()> {
        let repository = wasm_direct_example_base::repository();
        let mut command = match self.wasm_direct {
            Some(binary) => Command::new(binary),
            None => {
                let mut command = Command::new(self.cargo);
                command
                    .args(["run", "--release", "--manifest-path"])
                    .arg(repository.join(WASM_DIRECT_MANIFEST))
                    .arg("--target-dir")
                    .arg(repository.join(self.target_dir))
                    .args(["--no-default-features", "--features"])
                    .args([WASM_DIRECT_FEATURES, "--"]);
                command
            }
        };
        command
            .current_dir(&repository)
            .args(["--edma-kind", EDMA_KIND, "bench"])
            .arg("--namespace")
            .arg(format!("^{NAMESPACE}$"))
            .arg("--name")
            .arg(works::pattern(bench.works))
            .arg("--sample-size")
            .arg(bench.sample_size.to_string())
            .args(["--warmup-time", bench.warmup_time])
            .args(["--measurement-time", bench.measurement_time])
            .arg("--output-directory")
            .arg(path::absolute(bench.records)?)
            .arg(bench.guest)
            .stdin(Stdio::null())
            .stdout(File::create(output)?)
            .stderr(Stdio::inherit());
        ::wasm_direct_core::tracing::info!(?command, "timing the guest");
        let status = command.status()?;
        if !status.success() {
            bail!(Other, "wasm-direct bench ends with {status}")
        }
        Ok(())
    }
}
