//! The guest work run through `wasm-direct`: the runtime builds the guest
//! package, runs `placement/online` once with the request on its standard
//! input and hands back its standard output.

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use wasm_direct_core::{error::bail, result::Result};

use crate::consts::{
    EDMA_KIND, GUEST_FEATURES, GUEST_PACKAGE, NAMESPACE, PROFILE,
    WASM_DIRECT_MANIFEST, WORK,
};

/// The programs that run the guest.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Launcher<'a> {
    /// Cargo program that builds `wasm-direct` and the guest.
    pub(crate) cargo: &'a Path,
    /// Cargo target directory of `wasm-direct`, from the repository root.
    pub(crate) target_dir: &'a Path,
    /// A `wasm-direct` binary in place of the build.
    pub(crate) wasm_direct: Option<&'a Path>,
}

impl Launcher<'_> {
    /// Runs the work with `request` on its standard input and answers its
    /// standard output.
    pub(crate) fn run(&self, request: &[u8]) -> Result<Vec<u8>> {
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
                    .args(["--no-default-features", "--"]);
                command
            }
        };
        command
            .current_dir(&repository)
            .args(["--edma-kind", EDMA_KIND, "run"])
            .args(["--namespace", NAMESPACE, "--name", WORK])
            .args(["--profile", PROFILE, "--package", GUEST_PACKAGE])
            .args(["--features", GUEST_FEATURES])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        ::wasm_direct_core::tracing::info!(?command, "running the guest");
        let mut child = command.spawn()?;
        if let Some(mut input) = child.stdin.take() {
            input.write_all(request)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            bail!(Other, "wasm-direct ends with {}", output.status)
        }
        Ok(output.stdout)
    }
}
