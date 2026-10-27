// SPDX-License-Identifier: GPL-2.0-or-later
//! Command-line admission and invocation of scalar sigBPF images.

use wasm_direct_core::primitive::{SignedPrimitive, SplitPrimitive};
use wasm_direct_service_device_smartssd::kernel::{attach, offload};

use std::{
    env, fs,
    io::{self, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::process::ExitStatusExt,
    },
    process::{Command, ExitCode},
};

struct Registration(OwnedFd);
impl Drop for Registration {
    fn drop(&mut self) {
        let _ = attach::detach(self.0.as_fd());
    }
}

fn argument(text: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) =
        text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else if text.starts_with('0') && text.len() > 1 {
        u64::from_str_radix(&text[1..], 8)
    } else {
        text.parse()
    }
}

fn rejected(error: io::Error, log: &[u8]) -> ExitCode {
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    println!(
        "admitted=0 errno={}\n{}",
        error.raw_os_error().unwrap_or(libc::EINVAL),
        String::from_utf8_lossy(&log[..end])
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let arguments: Vec<_> = env::args().collect();
    let mode = arguments.get(1).map(String::as_str).unwrap_or("");
    if matches!(mode, "auto-hold" | "auto-paired") {
        return automatic(&arguments);
    }
    let start = if mode == "rules" { 4 } else { 3 };
    let execute = arguments.get(start).map(String::as_str) == Some("--");
    if !matches!(mode, "hold" | "paired" | "scalar" | "rules")
        || (!execute && arguments.len() != start + 5)
        || (execute && (arguments.len() < start + 2 || mode == "scalar"))
    {
        eprintln!(
            "usage: sigbpf-load <hold|paired|scalar> image state input auxiliary metadata lane\n       sigbpf-load rules image declarations state input auxiliary metadata lane\n       sigbpf-load <hold|paired> image -- command [arguments]\n       sigbpf-load rules image declarations -- command [arguments]"
        );
        return ExitCode::from(64);
    }
    let mut inputs = [0u64; 5];
    if !execute {
        for (input, text) in inputs.iter_mut().zip(&arguments[start..]) {
            let Ok(value) = argument(text) else {
                return ExitCode::from(64);
            };
            *input = value;
        }
    }
    let image = match fs::read(&arguments[2]) {
        Ok(image) => image,
        Err(error) => {
            eprintln!("image: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut log = vec![0u8; 65536];
    if mode == "scalar" {
        let descriptor = match attach::load_scalar(&image, &mut log) {
            Ok(descriptor) => descriptor,
            Err(error) => return rejected(error, &log),
        };
        return match attach::invoke_scalar(descriptor.as_fd(), inputs) {
            Ok(output) => {
                println!("admitted=1 output={output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("scalar execution: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let member = if mode == "rules" {
        2
    } else {
        u32::from(mode == "paired")
    };
    let registration = (|| -> io::Result<OwnedFd> {
        use polytime::sigbpf::prelude::*;
use polytime::sigbpf::{CircuitImage, Options, Rule};
        let rules = if mode == "rules" {
            polytime::sigbpf::decode_rules(&fs::read(&arguments[3])?)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?
        } else {
            vec![if member == 0 {
                Rule::hold()
            } else {
                Rule::paired()
            }]
        };
        let circuit =
            CircuitImage::from_bpf(&image, &rules, Options::default())
                .map_err(|outcome| {
                    io::Error::from_raw_os_error(match outcome.status {
                        3 => libc::E2BIG,
                        4 => libc::EINVAL,
                        _ => libc::EACCES,
                    })
                })?;
        let device = attach::Device::open(std::path::Path::new("/dev/sigbpf"))?;
        attach::attach_circuit(
            &device, &image, &circuit, member, 0, &rules, &mut log,
        )
    })();
    let descriptor = match registration {
        Ok(descriptor) => Registration(descriptor),
        Err(error) => return rejected(error, &log),
    };
    let result = if execute {
        println!("admitted=1 attached=1");
        if let Err(error) = io::stdout().flush() {
            eprintln!("stdout: {error}");
            return ExitCode::FAILURE;
        }
        match Command::new(&arguments[start + 1])
            .args(&arguments[start + 2..])
            .status()
        {
            Ok(status) => ExitCode::from(
                status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
                    .to_unsigned()
                    .low_half()
                    .low_half(),
            ),
            Err(error) => {
                eprintln!("signal command: {error}");
                ExitCode::from(127)
            }
        }
    } else {
        let run = || -> io::Result<u64> {
            let device =
                attach::Device::open(std::path::Path::new("/dev/sigbpf"))?;
            attach::invoke(&device, member, 0, inputs)
        };
        match run() {
            Ok(output) => {
                println!("admitted=1 output={output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("signal execution: {error}");
                ExitCode::FAILURE
            }
        }
    };
    drop(descriptor);
    result
}

fn automatic(arguments: &[String]) -> ExitCode {
    use polytime::sigbpf::prelude::*;
use polytime::sigbpf::{Options, Rule, SigBpfImage};
    use std::path::Path;
    if arguments.len() != 9 {
        eprintln!("usage: sigbpf-load <auto-hold|auto-paired> image namespace[,namespace...] state input auxiliary metadata lane\nUse - for local kernel placement.");
        return ExitCode::from(64);
    }
    let result = (|| -> io::Result<u64> {
        let member = u32::from(arguments[1] == "auto-paired");
        let image = SigBpfImage::new(fs::read(&arguments[2])?, vec![if member == 0 { Rule::hold() } else { Rule::paired() }], Options::default())
            .map_err(|outcome| io::Error::new(io::ErrorKind::InvalidData, format!("signal image status {}", outcome.status)))?;
        let mut inputs = [0; 5];
        for (input, text) in inputs.iter_mut().zip(&arguments[4..]) {
            *input = argument(text).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }
        let mut endpoints = Vec::new();
        for path in arguments[3].split(',').filter(|path| *path != "-") {
            match offload::Endpoint::open(Path::new(path)) {
                Ok(endpoint) => endpoints.push(endpoint),
                Err(error) => eprintln!("placement candidate {path}: {error}"),
            }
        }
        let placed = offload::Placement::automatic(&image, member, &endpoints, Path::new("/dev/sigbpf"))?;
        for (path, error) in &placed.attempts { eprintln!("placement candidate {}: {error}", path.display()); }
        if let Some((path, index)) = placed.device() { println!("placement=nvme namespace={} index={index}", path.display()); }
        else { println!("placement=kernel"); }
        let output = placed.invoke(inputs)?;
        placed.retire()?;
        Ok(output)
    })();
    match result {
        Ok(output) => { println!("admitted=1 output={output}"); ExitCode::SUCCESS },
        Err(error) => { eprintln!("automatic placement: {error}"); ExitCode::FAILURE },
    }
}
