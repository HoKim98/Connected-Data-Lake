//! A CNV1 backend child process the web demos own.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::Instant,
};

use crate::{
    consts::demo::{ANNOUNCE_POLL, ANNOUNCE_TIMEOUT},
    workspace::Workspace,
};

/// A CNV1 backend child process serving a fresh file image.
pub struct NvmeDemo {
    /// Backend process, stopped on drop.
    child: Child,
    /// Address the backend listens on.
    pub address: String,
    /// Logical block size of the namespace in bytes.
    pub block_size: u32,
    /// Namespace identifier.
    pub nsid: u32,
}

impl Drop for NvmeDemo {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            ::wasm_direct_core::tracing::warn!(
                "failed to kill the demo process: {error}"
            );
        }
        if let Err(error) = self.child.wait() {
            ::wasm_direct_core::tracing::warn!(
                "failed to wait for the demo process: {error}"
            );
        }
    }
}

impl NvmeDemo {
    /// Builds the example guest and backend in `workspace` and starts the
    /// backend on a fresh file image serving every connection.
    pub fn start(workspace: &Workspace) -> io::Result<Self> {
        let image = workspace.work_dir("browser-nvme")?.join("namespace.bin");
        Self::spawn(
            &Self::runner(workspace)?,
            &Self::module(workspace)?,
            &image,
            u32::MAX,
        )
    }

    /// Answers the example guest module, built on demand in `workspace`.
    pub fn module(workspace: &Workspace) -> io::Result<PathBuf> {
        workspace.wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )
    }

    /// Answers the example backend executable, built on demand in
    /// `workspace`.
    pub fn runner(workspace: &Workspace) -> io::Result<PathBuf> {
        workspace.build(
            "examples/web/converged-nvme-websocket/runner/Cargo.toml",
            &["--bin", "wasm-direct-example-web-converged-nvme-websocket"],
        )?;
        Ok(workspace
            .release("wasm-direct-example-web-converged-nvme-websocket"))
    }

    /// Starts `runner` with `module` on the new file image `image`, serving
    /// `connections` connections, and waits for its listening record.
    pub fn spawn(
        runner: &Path,
        module: &Path,
        image: &Path,
        connections: u32,
    ) -> io::Result<Self> {
        Self::spawn_sized(runner, module, image, connections, None)
    }

    /// Starts the backend with the requested fresh file capacity.
    pub fn spawn_sized(
        runner: &Path,
        module: &Path,
        image: &Path,
        connections: u32,
        file_bytes: Option<u64>,
    ) -> io::Result<Self> {
        let announce = image.with_extension("listening.json");
        let mut command = Command::new(runner);
        command
            .arg("--module")
            .arg(module)
            .arg("--file-new")
            .arg(image)
            .arg("--announce")
            .arg(&announce)
            .args(["--listen", "127.0.0.1:0"])
            .arg("--connections")
            .arg(connections.to_string());
        if let Some(bytes) = file_bytes {
            command.arg("--file-bytes").arg(bytes.to_string());
        }
        let mut demo = Self {
            child: command.spawn()?,
            address: String::new(),
            block_size: 0,
            nsid: 0,
        };
        let deadline = Instant::now() + ANNOUNCE_TIMEOUT;
        let record = loop {
            if let Ok(text) = fs::read_to_string(&announce) {
                break crate::json::from_str::<crate::json::Value>(&text)?;
            }
            if demo.child.try_wait()?.is_some() || Instant::now() > deadline {
                return Err(io::Error::other(
                    "the CNV1 demo backend ended before its listening record",
                ));
            }
            std::thread::sleep(ANNOUNCE_POLL);
        };
        let field = |name: &str| {
            record[name]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| crate::invalid("incomplete listening record"))
        };
        demo.address = record["address"]
            .as_str()
            .ok_or_else(|| crate::invalid("incomplete listening record"))?
            .to_owned();
        demo.block_size = field("blockSize")?;
        demo.nsid = field("nsid")?;
        Ok(demo)
    }
}
