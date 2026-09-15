//! A generated CNV1 backend owned by the browser demo process.
use std::{
    io::{self, BufRead},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct NvmeDemo {
    child: Child,
    pub address: String,
}
impl Drop for NvmeDemo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl NvmeDemo {
    pub fn start() -> io::Result<Self> {
        let module = example_runner::wasm(
            "web/converged-nvme-websocket",
            "converged_nvme_websocket_guest",
        )?;
        example_runner::build(
            "examples/web/converged-nvme-websocket/runner/Cargo.toml",
            &[],
        )?;
        let fixture =
            example_runner::work_dir("browser-nvme")?.join("namespace.bin");
        let child = Command::new(
            example_runner::target()
                .join("release/converged-nvme-websocket-runner"),
        )
        .arg("--module")
        .arg(module)
        .arg("--fixture-new")
        .arg(fixture)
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
                {
                    if info["event"] == "listening" {
                        if let Some(address) = info["address"].as_str() {
                            let _ = send.send(address.to_owned());
                        }
                    }
                }
            }
        });
        demo.address = receive
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| io::Error::other("CNV1 demo backend did not start"))?;
        Ok(demo)
    }
}
