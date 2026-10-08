//! A generated CNV1 backend owned by the browser demo process.

use std::{
    io::{self, BufRead},
    process::{Child, Command, Stdio},
    time::Duration,
};

/// A CNV1 backend child process serving a fresh file image.
pub struct NvmeDemo {
    /// Backend process, stopped on drop.
    child: Child,
    /// Address the backend listens on.
    pub address: String,
}

impl Drop for NvmeDemo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl NvmeDemo {
    /// Builds the guest and the backend, starts the backend on a fresh file
    /// image and waits for its listening address.
    pub fn start() -> io::Result<Self> {
        let module = wasm_direct_example_base::wasm(
            "web/converged-nvme-websocket",
            "wasm_direct_example_web_converged_nvme_websocket_guest",
        )?;
        wasm_direct_example_base::build(
            "examples/web/converged-nvme-websocket/runner/Cargo.toml",
            &[],
        )?;
        let image = wasm_direct_example_base::work_dir("browser-nvme")?
            .join("namespace.bin");
        let child =
            Command::new(wasm_direct_example_base::target().join(
                "release/wasm-direct-example-web-converged-nvme-websocket",
            ))
            .arg("--module")
            .arg(module)
            .arg("--file-new")
            .arg(image)
            .args(["--listen", "127.0.0.1:0", "--connections", "4294967295"])
            .env_remove("EXAMPLE_NVME_DEVICE")
            .stdout(Stdio::piped())
            .spawn()?;
        let mut demo = Self {
            child,
            address: String::new(),
        };
        let output =
            demo.child.stdout.take().ok_or_else(|| {
                io::Error::other("backend stdout unavailable")
            })?;
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in io::BufReader::new(output).lines() {
                let Ok(line) = line else { break };
                if let Ok(info) =
                    crate::json::from_str::<crate::json::Value>(&line)
                    && info["event"] == "listening"
                    && let Some(address) = info["address"].as_str()
                {
                    let _ = send.send(address.to_owned());
                }
            }
        });
        demo.address = receive
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| io::Error::other("CNV1 demo backend did not start"))?;
        Ok(demo)
    }
}
